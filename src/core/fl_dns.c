/* fl_dns.c - see fl_dns.h */
#include "fl_dns.h"
#include "fl_util.h"
#include "fl_wg_dev.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

/* ------------------------------------------------------------ resolv.conf */

void fl_resolv_parse_nameservers(const char *text, fl_strlist *out) {
    const char *line = text;
    while (line && *line) {
        const char *nl = strchr(line, '\n');
        size_t n = nl ? (size_t)(nl - line) : strlen(line);
        char buf[256];
        if (n >= sizeof buf) n = sizeof buf - 1;
        memcpy(buf, line, n);
        buf[n] = 0;
        char kw[32], val[128];
        if (sscanf(buf, " %31s %127s", kw, val) == 2 && !strcmp(kw, "nameserver") && !fl_strlist_has(out, val))
            fl_strlist_add(out, val);
        line = nl ? nl + 1 : NULL;
    }
}

static char *read_all(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fl_buf b = {0};
    char tmp[4096];
    size_t n;
    while ((n = fread(tmp, 1, sizeof tmp, f)) > 0) fl_buf_append(&b, tmp, n);
    fclose(f);
    *len = b.len;
    return fl_buf_steal(&b);
}

static int write_all_file(const char *path, const char *data, size_t n) {
    char tmp[300];
    snprintf(tmp, sizeof tmp, "%s.corplink-c.tmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, data + off, n - off);
        if (w <= 0) { close(fd); unlink(tmp); return -1; }
        off += (size_t)w;
    }
    fchmod(fd, 0644);
    if (close(fd) || rename(tmp, path)) { unlink(tmp); return -1; }
    return 0;
}

int fl_resolv_install(fl_resolv_backup *b, const char *path, const fl_strlist *listen,
                      const fl_strlist *search, char *err, size_t errcap) {
    memset(b, 0, sizeof *b);
    fl_strlcpy(b->path, path, sizeof b->path);
    struct stat lst;
    if (lstat(path, &lst) == 0 && S_ISLNK(lst.st_mode)) {
        ssize_t n = readlink(path, b->link_target, sizeof b->link_target - 1);
        if (n > 0) b->link_target[n] = 0;
        else b->link_target[0] = 0;
    }
    b->content = read_all(path, &b->len);   /* through the link, if any */

    fl_buf nb = {0};
    fl_buf_puts(&nb, "# written by corplink-c while the VPN is connected; restored on disconnect\n");
    for (int i = 0; i < listen->n; i++) fl_buf_printf(&nb, "nameserver %s\n", listen->v[i]);
    fl_buf_puts(&nb, "search");
    for (int i = 0; search && i < search->n; i++) fl_buf_printf(&nb, " %s", search->v[i]);
    fl_buf_puts(&nb, " localdomain\n");

    if (b->link_target[0] && unlink(path) != 0) {
        snprintf(err, errcap, "cannot replace symlink %s: %s", path, strerror(errno));
        fl_buf_free(&nb);
        return -1;
    }
    if (write_all_file(path, nb.data, nb.len)) {
        snprintf(err, errcap, "cannot write %s: %s", path, strerror(errno));
        fl_buf_free(&nb);
        if (b->link_target[0] && symlink(b->link_target, path)) { /* best effort */ }
        return -1;
    }
    fl_buf_free(&nb);
    b->installed = 1;
    return 0;
}

int fl_resolv_restore(fl_resolv_backup *b) {
    if (!b->installed) return 0;
    int rc = 0;
    if (b->link_target[0]) {
        unlink(b->path);
        rc = symlink(b->link_target, b->path);
    } else if (b->content) {
        rc = write_all_file(b->path, b->content, b->len);
    } else {
        rc = unlink(b->path);
    }
    if (rc == 0) {
        b->installed = 0;
        free(b->content);
        b->content = NULL;
    }
    return rc;
}

/* ------------------------------------------------------------ query helpers */

int fl_dns_qname(const uint8_t *msg, size_t n, char *out, size_t cap) {
    if (n < 12 || cap < 2) return -1;
    size_t off = 12, o = 0;
    for (int labels = 0; labels < 128; labels++) {
        if (off >= n) return -1;
        uint8_t l = msg[off++];
        if (l == 0) { out[o] = 0; return o ? 0 : (out[0] = 0, 0); }
        if (l & 0xC0) return -1;               /* no compression in a question */
        if (off + l > n || o + l + 2 > cap) return -1;
        if (o) out[o++] = '.';
        for (uint8_t i = 0; i < l; i++) out[o++] = (char)tolower(msg[off + i]);
        off += l;
    }
    return -1;
}

int fl_dns_domain_match(const char *name, const fl_strlist *domains) {
    size_t nl = strlen(name);
    for (int i = 0; i < domains->n; i++) {
        const char *d = domains->v[i];
        if (!strncmp(d, "*.", 2)) d += 2;
        while (*d == '.') d++;
        size_t dl = strlen(d);
        while (dl && d[dl - 1] == '.') dl--;
        if (!dl || dl > nl) continue;
        if (strncasecmp(name + nl - dl, d, dl) == 0 && (nl == dl || name[nl - dl - 1] == '.')) return 1;
    }
    return 0;
}

const char *fl_dns_pick_upstream(const fl_dns_cfg *cfg, const char *qname) {
    int vpn = cfg->vpn_dns.n && (cfg->all_to_vpn || fl_dns_domain_match(qname, &cfg->split_domains));
    if (vpn) return cfg->vpn_dns.v[0];
    if (cfg->local_dns.n) return cfg->local_dns.v[0];
    return cfg->vpn_dns.n ? cfg->vpn_dns.v[0] : NULL;
}

/* ------------------------------------------------------------ proxy */

static int sockaddr_for(const char *ip, int port, struct sockaddr_storage *ss, socklen_t *len) {
    memset(ss, 0, sizeof *ss);
    struct sockaddr_in *a4 = (struct sockaddr_in *)ss;
    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)ss;
    if (inet_pton(AF_INET, ip, &a4->sin_addr) == 1) {
        a4->sin_family = AF_INET; a4->sin_port = htons((uint16_t)port); *len = sizeof *a4; return 0;
    }
    if (inet_pton(AF_INET6, ip, &a6->sin6_addr) == 1) {
        a6->sin6_family = AF_INET6; a6->sin6_port = htons((uint16_t)port); *len = sizeof *a6; return 0;
    }
    return -1;
}

static void forward_query(fl_dns_proxy *p, uint8_t *msg, size_t n, const struct sockaddr_storage *from,
                          socklen_t fromlen) {
    char qname[256];
    if (fl_dns_qname(msg, n, qname, sizeof qname)) return;
    const char *up = fl_dns_pick_upstream(&p->cfg, qname);
    if (!up) return;
    struct sockaddr_storage to;
    socklen_t tolen;
    if (sockaddr_for(up, p->cfg.upstream_port ? p->cfg.upstream_port : 53, &to, &tolen)) return;
    long long now = fl_mono_ms();
    int slot = -1;
    for (int i = 0; i < 256; i++) {
        if (!p->pend[i].used || now - p->pend[i].t_ms > 5000) { slot = i; break; }
    }
    if (slot < 0) return;
    fl_dns_pending *pe = &p->pend[slot];
    pe->used = 1;
    pe->client_id = (uint16_t)(msg[0] << 8 | msg[1]);
    pe->proxy_id = (uint16_t)((p->next_id++ & 0xFF00) | (unsigned)slot);
    if (fromlen > sizeof pe->client_addr) fromlen = sizeof pe->client_addr;
    memcpy(pe->client_addr, from, fromlen);
    pe->client_len = fromlen;
    pe->t_ms = now;
    msg[0] = (uint8_t)(pe->proxy_id >> 8);
    msg[1] = (uint8_t)pe->proxy_id;
    int fd = to.ss_family == AF_INET6 ? -1 : p->ufd;
    if (fd < 0) { pe->used = 0; return; }   /* IPv6 upstreams not supported */
    sendto(fd, msg, n, 0, (struct sockaddr *)&to, tolen);
    p->queries++;
    if (p->cfg.vpn_dns.n && !strcmp(up, p->cfg.vpn_dns.v[0])) p->to_vpn++; else p->to_local++;
}

static void relay_answer(fl_dns_proxy *p, uint8_t *msg, size_t n) {
    if (n < 12) return;
    uint16_t id = (uint16_t)(msg[0] << 8 | msg[1]);
    fl_dns_pending *pe = &p->pend[id & 0xFF];
    if (!pe->used || pe->proxy_id != id) return;
    msg[0] = (uint8_t)(pe->client_id >> 8);
    msg[1] = (uint8_t)pe->client_id;
    sendto(p->lfd, msg, n, 0, (struct sockaddr *)pe->client_addr, pe->client_len);
    pe->used = 0;
}

static void *proxy_thread(void *arg) {
    fl_dns_proxy *p = arg;
    uint8_t buf[4096];
    while (!p->stop) {
        struct pollfd pf[2] = { { p->lfd, POLLIN, 0 }, { p->ufd, POLLIN, 0 } };
        if (poll(pf, 2, 200) <= 0) continue;
        if (pf[0].revents & POLLIN) {
            struct sockaddr_storage from;
            socklen_t fl = sizeof from;
            ssize_t r = recvfrom(p->lfd, buf, sizeof buf, MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
            if (r > 0) forward_query(p, buf, (size_t)r, &from, fl);
        }
        if (pf[1].revents & POLLIN) {
            ssize_t r = recv(p->ufd, buf, sizeof buf, MSG_DONTWAIT);
            if (r > 0) relay_answer(p, buf, (size_t)r);
        }
    }
    return NULL;
}

static void cfg_copy(fl_dns_cfg *d, const fl_dns_cfg *s) {
    memset(d, 0, sizeof *d);
    d->listen_ip = s->listen_ip;
    d->port = s->port;
    d->all_to_vpn = s->all_to_vpn;
    d->upstream_port = s->upstream_port;
    for (int i = 0; i < s->vpn_dns.n; i++) fl_strlist_add(&d->vpn_dns, s->vpn_dns.v[i]);
    for (int i = 0; i < s->local_dns.n; i++) fl_strlist_add(&d->local_dns, s->local_dns.v[i]);
    for (int i = 0; i < s->split_domains.n; i++) fl_strlist_add(&d->split_domains, s->split_domains.v[i]);
}

void fl_dns_cfg_free(fl_dns_cfg *c) {
    fl_strlist_free(&c->vpn_dns);
    fl_strlist_free(&c->local_dns);
    fl_strlist_free(&c->split_domains);
}

int fl_dns_proxy_start(fl_dns_proxy *p, const fl_dns_cfg *cfg, char *err, size_t errcap) {
    memset(p, 0, sizeof *p);
    p->lfd = p->ufd = -1;
    cfg_copy(&p->cfg, cfg);
    struct sockaddr_storage ss;
    socklen_t sl;
    if (sockaddr_for(cfg->listen_ip ? cfg->listen_ip : "127.0.0.1", cfg->port ? cfg->port : 53, &ss, &sl)) {
        snprintf(err, errcap, "bad DNS listen address");
        goto fail;
    }
    p->lfd = socket(ss.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int one = 1;
    if (p->lfd >= 0) setsockopt(p->lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (p->lfd < 0 || bind(p->lfd, (struct sockaddr *)&ss, sl) < 0) {
        snprintf(err, errcap, "DNS proxy bind %s:%d: %s", cfg->listen_ip ? cfg->listen_ip : "127.0.0.1",
                 cfg->port ? cfg->port : 53, strerror(errno));
        goto fail;
    }
    p->ufd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (p->ufd < 0) { snprintf(err, errcap, "DNS upstream socket: %s", strerror(errno)); goto fail; }
    if (pthread_create(&p->thread, NULL, proxy_thread, p)) { snprintf(err, errcap, "DNS thread"); goto fail; }
    p->running = 1;
    return 0;
fail:
    if (p->lfd >= 0) close(p->lfd);
    if (p->ufd >= 0) close(p->ufd);
    p->lfd = p->ufd = -1;
    fl_dns_cfg_free(&p->cfg);
    return -1;
}

void fl_dns_proxy_stop(fl_dns_proxy *p) {
    if (!p->running) return;
    p->stop = 1;
    pthread_join(p->thread, NULL);
    close(p->lfd);
    close(p->ufd);
    p->lfd = p->ufd = -1;
    fl_dns_cfg_free(&p->cfg);
    p->running = 0;
}

int fl_dns_check_privileges(const char *resolv_path, int port, char *why, size_t cap) {
    if (geteuid() == 0) return 0;
    unsigned long long eff = 0;
    FILE *f = fopen("/proc/self/status", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof line, f))
            if (!strncmp(line, "CapEff:", 7)) { eff = strtoull(line + 7, NULL, 16); break; }
        fclose(f);
    }
    if (port < 1024 && !(eff & (1ULL << 10))) {
        snprintf(why, cap, "the DNS proxy on port %d needs root or CAP_NET_BIND_SERVICE", port);
        return -1;
    }
    /* writing resolv.conf: the directory must be writable (we replace the file) */
    char dir[256];
    fl_strlcpy(dir, resolv_path, sizeof dir);
    char *slash = strrchr(dir, '/');
    if (slash) { if (slash == dir) slash[1] = 0; else *slash = 0; }
    if (access(dir, W_OK) != 0) {
        snprintf(why, cap, "rewriting %s needs root (directory not writable)", resolv_path);
        return -1;
    }
    return 0;
}
