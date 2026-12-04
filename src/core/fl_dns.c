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

static const char *pick_upstream(const fl_dns_cfg *cfg, const char *qname, int *is_vpn) {
    int vpn = cfg->vpn_dns.n && (cfg->all_to_vpn || fl_dns_domain_match(qname, &cfg->split_domains));
    if (vpn) { *is_vpn = 1; return cfg->vpn_dns.v[0]; }
    if (cfg->local_dns.n) { *is_vpn = 0; return cfg->local_dns.v[0]; }
    *is_vpn = cfg->vpn_dns.n > 0;
    return cfg->vpn_dns.n ? cfg->vpn_dns.v[0] : NULL;
}

const char *fl_dns_pick_upstream(const fl_dns_cfg *cfg, const char *qname) {
    int is_vpn = 0;
    return pick_upstream(cfg, qname, &is_vpn);
}

static int upstream_port(const fl_dns_cfg *cfg, int is_vpn) {
    int p = is_vpn ? cfg->upstream_port_vpn : cfg->upstream_port_local;
    if (!p) p = cfg->upstream_port;
    return p ? p : 53;
}

/* skip a possibly-compressed DNS name; returns the offset after it or -1 */
static long skip_name(const uint8_t *msg, size_t n, size_t off) {
    int jumps = 0;
    size_t next = 0;
    for (;;) {
        if (off >= n) return -1;
        uint8_t l = msg[off];
        if (l == 0) return (long)(next ? next : off + 1);
        if ((l & 0xC0) == 0xC0) {
            if (off + 1 >= n) return -1;
            if (!next) next = off + 2;
            off = ((size_t)(l & 0x3F) << 8) | msg[off + 1];
            if (++jumps > 16) return -1;
            continue;
        }
        if (l & 0xC0) return -1;
        off += 1 + l;
        if (off > n) return -1;
    }
}

int fl_dns_answer_a_records(const uint8_t *msg, size_t n, char ips[][64], int max) {
    if (n < 12 || max <= 0) return -1;
    int qd = (msg[4] << 8) | msg[5];
    int an = (msg[6] << 8) | msg[7];
    size_t off = 12;
    for (int i = 0; i < qd; i++) {
        long e = skip_name(msg, n, off);
        if (e < 0 || (size_t)e + 4 > n) return -1;
        off = (size_t)e + 4;
    }
    int count = 0;
    for (int i = 0; i < an; i++) {
        long e = skip_name(msg, n, off);
        if (e < 0 || (size_t)e + 10 > n) return -1;
        off = (size_t)e;
        int type = (msg[off] << 8) | msg[off + 1];
        int class_ = (msg[off + 2] << 8) | msg[off + 3];
        int rdlen = (msg[off + 8] << 8) | msg[off + 9];
        off += 10;
        if (off + (size_t)rdlen > n) return -1;
        if (type == 1 && class_ == 1 && rdlen == 4 && count < max) {
            struct in_addr a;
            memcpy(&a, msg + off, 4);
            if (inet_ntop(AF_INET, &a, ips[count], 64)) count++;
        }
        off += (size_t)rdlen;
    }
    return count;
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

static void maybe_learn(fl_dns_proxy *p, const char *qname, const uint8_t *msg, size_t n) {
    if (!p->cfg.on_learned || !qname[0]) return;
    if (!fl_dns_domain_match(qname, &p->cfg.split_domains)) return;
    char ips[8][64];
    int count = fl_dns_answer_a_records(msg, n, ips, 8);
    if (count <= 0) return;
    const char *ptrs[8];
    for (int i = 0; i < count; i++) ptrs[i] = ips[i];
    p->learned++;
    p->cfg.on_learned(p->cfg.on_learned_user, qname, ptrs, count);
}

static void forward_query(fl_dns_proxy *p, uint8_t *msg, size_t n, const struct sockaddr_storage *from,
                          socklen_t fromlen) {
    char qname[256];
    if (fl_dns_qname(msg, n, qname, sizeof qname)) return;
    int is_vpn = 0;
    const char *up = pick_upstream(&p->cfg, qname, &is_vpn);
    if (!up) return;
    struct sockaddr_storage to;
    socklen_t tolen;
    if (sockaddr_for(up, upstream_port(&p->cfg, is_vpn), &to, &tolen)) return;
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
    fl_strlcpy(pe->qname, qname, sizeof pe->qname);
    msg[0] = (uint8_t)(pe->proxy_id >> 8);
    msg[1] = (uint8_t)pe->proxy_id;
    int fd = to.ss_family == AF_INET6 ? -1 : p->ufd;
    if (fd < 0) { pe->used = 0; return; }   /* IPv6 upstreams not supported over UDP */
    sendto(fd, msg, n, 0, (struct sockaddr *)&to, tolen);
    p->queries++;
    if (is_vpn) p->to_vpn++; else p->to_local++;
}

static void relay_answer(fl_dns_proxy *p, uint8_t *msg, size_t n) {
    if (n < 12) return;
    uint16_t id = (uint16_t)(msg[0] << 8 | msg[1]);
    fl_dns_pending *pe = &p->pend[id & 0xFF];
    if (!pe->used || pe->proxy_id != id) return;
    msg[0] = (uint8_t)(pe->client_id >> 8);
    msg[1] = (uint8_t)pe->client_id;
    sendto(p->lfd, msg, n, 0, (struct sockaddr *)pe->client_addr, pe->client_len);
    char qname[256];
    fl_strlcpy(qname, pe->qname, sizeof qname);
    pe->used = 0;
    maybe_learn(p, qname, msg, n);
}

/* ------------------------------------------------------------ DNS over TCP
 * Length-prefixed messages (RFC 1035 §4.2.2), one upstream connection per
 * query, sequential queries per client connection. Bounded: at most
 * FL_DNS_TCP_MAX_CLIENTS clients, FL_DNS_TCP_MSG_MAX bytes per message,
 * FL_DNS_TCP_TIMEOUT_MS per stage. All state lives in the proxy thread. */

enum { TCP_READ, TCP_CONNECT, TCP_WRITE_UP, TCP_READ_UP, TCP_WRITE_CLIENT };

static void tcp_close(fl_dns_tcp_client *c) {
    if (c->fd >= 0) close(c->fd);
    if (c->ufd >= 0) close(c->ufd);
    c->fd = c->ufd = -1;
    c->have = c->want = c->sent = 0;
    c->qname[0] = 0;
}

static int set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    return fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0 ? -1 : 0;
}

/* 1 = buffer full, 0 = progress/would-block, -1 = error/closed */
static int tcp_fill(fl_dns_tcp_client *c, int fd) {
    while (c->have < c->want) {
        ssize_t r = recv(fd, c->buf + c->have, c->want - c->have, 0);
        if (r > 0) { c->have += (size_t)r; continue; }
        if (r == 0) return -1;
        if (errno == EINTR) continue;
        return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
    }
    return 1;
}

static int tcp_flush(fl_dns_tcp_client *c, int fd) {
    while (c->sent < c->want) {
        ssize_t w = send(fd, c->buf + c->sent, c->want - c->sent, MSG_NOSIGNAL);
        if (w > 0) { c->sent += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        return w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
    }
    return 1;
}

/* a full client query is in buf[2..want): pick an upstream and connect */
static int tcp_start_upstream(fl_dns_proxy *p, fl_dns_tcp_client *c) {
    size_t n = c->want - 2;
    if (fl_dns_qname(c->buf + 2, n, c->qname, sizeof c->qname)) return -1;
    int is_vpn = 0;
    const char *up = pick_upstream(&p->cfg, c->qname, &is_vpn);
    if (!up) return -1;
    struct sockaddr_storage to;
    socklen_t tolen;
    if (sockaddr_for(up, upstream_port(&p->cfg, is_vpn), &to, &tolen)) return -1;
    c->ufd = socket(to.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (c->ufd < 0 || set_nonblock(c->ufd)) return -1;
    p->queries++;
    p->tcp_queries++;
    if (is_vpn) p->to_vpn++; else p->to_local++;
    c->deadline_ms = fl_mono_ms() + FL_DNS_TCP_TIMEOUT_MS;
    if (connect(c->ufd, (struct sockaddr *)&to, tolen) == 0) {
        c->state = TCP_WRITE_UP;
        c->sent = 0;
        return 0;
    }
    if (errno != EINPROGRESS) return -1;
    c->state = TCP_CONNECT;
    return 0;
}

static void tcp_service(fl_dns_proxy *p, fl_dns_tcp_client *c, short client_ev, short up_ev) {
    int rc;
    switch (c->state) {
    case TCP_READ:
        if (!(client_ev & (POLLIN | POLLERR | POLLHUP))) return;
        rc = tcp_fill(c, c->fd);
        if (rc < 0) { tcp_close(c); return; }
        if (rc == 0) return;
        if (c->want == 2) {
            size_t len = ((size_t)c->buf[0] << 8) | c->buf[1];
            if (len < 12 || len > FL_DNS_TCP_MSG_MAX) { tcp_close(c); return; }
            c->want = 2 + len;
            return;
        }
        if (tcp_start_upstream(p, c)) tcp_close(c);
        return;
    case TCP_CONNECT: {
        if (!(up_ev & (POLLOUT | POLLERR | POLLHUP))) return;
        int err = 0;
        socklen_t el = sizeof err;
        if (getsockopt(c->ufd, SOL_SOCKET, SO_ERROR, &err, &el) || err) { tcp_close(c); return; }
        c->state = TCP_WRITE_UP;
        c->sent = 0;
        return;
    }
    case TCP_WRITE_UP:
        if (!(up_ev & (POLLOUT | POLLERR | POLLHUP))) return;
        rc = tcp_flush(c, c->ufd);
        if (rc < 0) { tcp_close(c); return; }
        if (rc == 0) return;
        c->state = TCP_READ_UP;
        c->have = 0;
        c->want = 2;
        c->deadline_ms = fl_mono_ms() + FL_DNS_TCP_TIMEOUT_MS;
        return;
    case TCP_READ_UP:
        if (!(up_ev & (POLLIN | POLLERR | POLLHUP))) return;
        rc = tcp_fill(c, c->ufd);
        if (rc < 0) { tcp_close(c); return; }
        if (rc == 0) return;
        if (c->want == 2) {
            size_t len = ((size_t)c->buf[0] << 8) | c->buf[1];
            if (len < 12 || len > FL_DNS_TCP_MSG_MAX) { tcp_close(c); return; }
            c->want = 2 + len;
            return;
        }
        maybe_learn(p, c->qname, c->buf + 2, c->want - 2);
        close(c->ufd);
        c->ufd = -1;
        c->state = TCP_WRITE_CLIENT;
        c->sent = 0;
        c->deadline_ms = fl_mono_ms() + FL_DNS_TCP_TIMEOUT_MS;
        return;
    case TCP_WRITE_CLIENT:
        if (!(client_ev & (POLLOUT | POLLERR | POLLHUP))) return;
        rc = tcp_flush(c, c->fd);
        if (rc < 0) { tcp_close(c); return; }
        if (rc == 0) return;
        c->state = TCP_READ;
        c->have = 0;
        c->want = 2;
        c->qname[0] = 0;
        c->deadline_ms = fl_mono_ms() + FL_DNS_TCP_TIMEOUT_MS;
        return;
    }
}

static void tcp_accept(fl_dns_proxy *p) {
    for (;;) {
        int fd = accept(p->tfd, NULL, NULL);
        if (fd < 0) return;
        fl_dns_tcp_client *slot = NULL;
        for (int i = 0; i < FL_DNS_TCP_MAX_CLIENTS; i++)
            if (p->tcp[i].fd < 0) { slot = &p->tcp[i]; break; }
        if (!slot || set_nonblock(fd)) { close(fd); continue; }
        if (!slot->buf) slot->buf = malloc(2 + FL_DNS_TCP_MSG_MAX);
        if (!slot->buf) { close(fd); continue; }
        slot->fd = fd;
        slot->ufd = -1;
        slot->state = TCP_READ;
        slot->have = 0;
        slot->want = 2;
        slot->sent = 0;
        slot->qname[0] = 0;
        slot->deadline_ms = fl_mono_ms() + FL_DNS_TCP_TIMEOUT_MS;
    }
}

static void *proxy_thread(void *arg) {
    fl_dns_proxy *p = arg;
    uint8_t buf[4096];
    while (!p->stop) {
        struct pollfd pf[3 + 2 * FL_DNS_TCP_MAX_CLIENTS];
        int client_idx[FL_DNS_TCP_MAX_CLIENTS], up_idx[FL_DNS_TCP_MAX_CLIENTS];
        int np = 0;
        pf[np++] = (struct pollfd){ p->lfd, POLLIN, 0 };
        pf[np++] = (struct pollfd){ p->ufd, POLLIN, 0 };
        int i_tfd = -1;
        if (p->tfd >= 0) { i_tfd = np; pf[np++] = (struct pollfd){ p->tfd, POLLIN, 0 }; }
        for (int i = 0; i < FL_DNS_TCP_MAX_CLIENTS; i++) {
            fl_dns_tcp_client *c = &p->tcp[i];
            client_idx[i] = up_idx[i] = -1;
            if (c->fd < 0) continue;
            short cev = c->state == TCP_READ ? POLLIN : c->state == TCP_WRITE_CLIENT ? POLLOUT : 0;
            if (cev) { client_idx[i] = np; pf[np++] = (struct pollfd){ c->fd, cev, 0 }; }
            if (c->ufd >= 0) {
                short uev = c->state == TCP_READ_UP ? POLLIN : POLLOUT;
                up_idx[i] = np;
                pf[np++] = (struct pollfd){ c->ufd, uev, 0 };
            }
        }
        int pr = poll(pf, (nfds_t)np, 200);
        long long now = fl_mono_ms();
        for (int i = 0; i < FL_DNS_TCP_MAX_CLIENTS; i++)
            if (p->tcp[i].fd >= 0 && now > p->tcp[i].deadline_ms) tcp_close(&p->tcp[i]);
        if (pr <= 0) continue;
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
        if (i_tfd >= 0 && (pf[i_tfd].revents & POLLIN)) tcp_accept(p);
        for (int i = 0; i < FL_DNS_TCP_MAX_CLIENTS; i++) {
            if (p->tcp[i].fd < 0) continue;
            short cev = client_idx[i] >= 0 ? pf[client_idx[i]].revents : 0;
            short uev = up_idx[i] >= 0 ? pf[up_idx[i]].revents : 0;
            if (cev || uev) tcp_service(p, &p->tcp[i], cev, uev);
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
    d->upstream_port_vpn = s->upstream_port_vpn;
    d->upstream_port_local = s->upstream_port_local;
    d->no_tcp = s->no_tcp;
    d->on_learned = s->on_learned;
    d->on_learned_user = s->on_learned_user;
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
    p->lfd = p->ufd = p->tfd = -1;
    for (int i = 0; i < FL_DNS_TCP_MAX_CLIENTS; i++) p->tcp[i].fd = p->tcp[i].ufd = -1;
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
    if (!cfg->no_tcp) {
        /* TCP on the same address/port; failure is non-fatal (UDP still
         * serves) but recorded in tcp_error instead of silently absent */
        p->tfd = socket(ss.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (p->tfd >= 0) setsockopt(p->tfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (p->tfd < 0 || bind(p->tfd, (struct sockaddr *)&ss, sl) < 0 ||
            listen(p->tfd, FL_DNS_TCP_MAX_CLIENTS) < 0 || set_nonblock(p->tfd)) {
            snprintf(p->tcp_error, sizeof p->tcp_error, "DNS TCP listen %s:%d: %s",
                     cfg->listen_ip ? cfg->listen_ip : "127.0.0.1",
                     cfg->port ? cfg->port : 53, strerror(errno));
            if (p->tfd >= 0) close(p->tfd);
            p->tfd = -1;
        }
    }
    if (pthread_create(&p->thread, NULL, proxy_thread, p)) { snprintf(err, errcap, "DNS thread"); goto fail; }
    p->running = 1;
    return 0;
fail:
    if (p->lfd >= 0) close(p->lfd);
    if (p->ufd >= 0) close(p->ufd);
    if (p->tfd >= 0) close(p->tfd);
    p->lfd = p->ufd = p->tfd = -1;
    fl_dns_cfg_free(&p->cfg);
    return -1;
}

void fl_dns_proxy_stop(fl_dns_proxy *p) {
    if (!p->running) return;
    p->stop = 1;
    pthread_join(p->thread, NULL);
    close(p->lfd);
    close(p->ufd);
    if (p->tfd >= 0) close(p->tfd);
    p->lfd = p->ufd = p->tfd = -1;
    for (int i = 0; i < FL_DNS_TCP_MAX_CLIENTS; i++) {
        tcp_close(&p->tcp[i]);
        free(p->tcp[i].buf);
        p->tcp[i].buf = NULL;
    }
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
