/* fl_netcfg.c - see fl_netcfg.h */
#include "fl_netcfg.h"
#include "fl_util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* ------------------------------------------------------------ commands */

int fl_cmd_exec_default(void *user, const char *const *argv) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int nul = open("/dev/null", O_RDWR);
        if (nul >= 0) { dup2(nul, 1); dup2(nul, 2); }
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

int fl_cmd_line(const fl_cmd_runner *r, const char *fmt, ...) {
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    const char *argv[32];
    int n = 0;
    for (char *tok = strtok(line, " "); tok && n < 31; tok = strtok(NULL, " ")) argv[n++] = tok;
    argv[n] = NULL;
    if (!n) return -1;
    return (r && r->run) ? r->run(r->user, argv) : fl_cmd_exec_default(NULL, argv);
}

/* ------------------------------------------------------------ string lists */

void fl_strlist_add(fl_strlist *l, const char *s) {
    char **v = realloc(l->v, sizeof *v * (size_t)(l->n + 1));
    if (!v) return;
    l->v = v;
    l->v[l->n++] = fl_strdup(s);
}

void fl_strlist_free(fl_strlist *l) {
    for (int i = 0; i < l->n; i++) free(l->v[i]);
    free(l->v);
    l->v = NULL;
    l->n = 0;
}

int fl_strlist_has(const fl_strlist *l, const char *s) {
    for (int i = 0; i < l->n; i++) if (!strcmp(l->v[i], s)) return 1;
    return 0;
}

static void strlist_copy(fl_strlist *dst, const fl_strlist *src) {
    memset(dst, 0, sizeof *dst);
    for (int i = 0; i < src->n; i++) fl_strlist_add(dst, src->v[i]);
}

void fl_net_plan_free(fl_net_plan *p) {
    fl_strlist_free(&p->routes4);
    fl_strlist_free(&p->routes6);
    fl_strlist_free(&p->exclude4);
    fl_strlist_free(&p->dns_hosts4);
}

/* ------------------------------------------------------------ parsing */

int fl_parse_proc_route(const char *text, fl_gateway *out) {
    memset(out, 0, sizeof *out);
    const char *line = text;
    unsigned best_metric = ~0u;
    int found = 0;
    while (line && *line) {
        const char *nl = strchr(line, '\n');
        char buf[256];
        size_t n = nl ? (size_t)(nl - line) : strlen(line);
        if (n >= sizeof buf) n = sizeof buf - 1;
        memcpy(buf, line, n);
        buf[n] = 0;
        char ifn[32];
        unsigned dest, gw, flags, refcnt, use, metric, mask;
        if (sscanf(buf, "%31s %x %x %x %u %u %u %x", ifn, &dest, &gw, &flags, &refcnt, &use, &metric, &mask) == 8 &&
            dest == 0 && mask == 0 && (flags & 1) && strcmp(ifn, FL_TUN_NAME) && metric < best_metric) {
            best_metric = metric;
            fl_strlcpy(out->dev, ifn, sizeof out->dev);
            out->gw[0] = 0;
            if (flags & 2) {     /* RTF_GATEWAY; the value is in network byte order as read */
                struct in_addr a;
                a.s_addr = gw;
                inet_ntop(AF_INET, &a, out->gw, sizeof out->gw);
            }
            found = 1;
        }
        line = nl ? nl + 1 : NULL;
    }
    return found ? 0 : -1;
}

int fl_read_default_gateway(fl_gateway *out) {
    FILE *f = fopen("/proc/net/route", "r");
    if (!f) return -1;
    char buf[8192];
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    return fl_parse_proc_route(buf, out);
}

int fl_route_normalise(const char *in, char *out, size_t cap) {
    char tmp[96], addr[96];
    if (!in) return 0;
    fl_strlcpy(tmp, in, sizeof tmp);
    fl_trim_inplace(tmp);
    char *slash = strchr(tmp, '/');
    int len = -1;
    if (slash) {
        *slash = 0;
        char *end = NULL;
        long l = strtol(slash + 1, &end, 10);
        if (!end || *end || l < 0) return 0;
        len = (int)l;
    }
    fl_strlcpy(addr, tmp, sizeof addr);
    unsigned char bin[16];
    if (inet_pton(AF_INET, addr, bin) == 1) {
        if (len < 0) len = 32;
        if (len > 32) return 0;
        snprintf(out, cap, "%s/%d", addr, len);
        return 4;
    }
    if (inet_pton(AF_INET6, addr, bin) == 1) {
        if (len < 0) len = 128;
        if (len > 128) return 0;
        snprintf(out, cap, "%s/%d", addr, len);
        return 6;
    }
    return 0;
}

int fl_mask_to_prefix(const char *mask) {
    if (!mask || !*mask) return -1;
    if (!strchr(mask, '.')) {
        char *end = NULL;
        long l = strtol(mask, &end, 10);
        return (end && !*end && l >= 0 && l <= 32) ? (int)l : -1;
    }
    struct in_addr a;
    if (inet_pton(AF_INET, mask, &a) != 1) return -1;
    uint32_t m = ntohl(a.s_addr);
    int p = 0;
    while (p < 32 && (m & (0x80000000u >> p))) p++;
    if (p < 32 && (m << p)) return -1;    /* not contiguous */
    return p;
}

/* ------------------------------------------------------------ privileges */

int fl_net_check_privileges(char *why, size_t cap) {
    if (geteuid() == 0) return 0;
    /* CapEff from our own process status (local state, never sent anywhere) */
    FILE *f = fopen("/proc/self/status", "r");
    unsigned long long eff = 0;
    if (f) {
        char line[256];
        while (fgets(line, sizeof line, f))
            if (!strncmp(line, "CapEff:", 7)) { eff = strtoull(line + 7, NULL, 16); break; }
        fclose(f);
    }
    if (eff & (1ULL << 12)) return 0;     /* CAP_NET_ADMIN */
    if (why) snprintf(why, cap, "connecting needs root or CAP_NET_ADMIN (TUN device, addresses, routes); "
                                "run with sudo or `setcap cap_net_admin,cap_net_bind_service+ep`");
    return -1;
}

/* ------------------------------------------------------------ TUN */

int fl_tun_open(const char *name, char *err, size_t errcap) {
    int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) { snprintf(err, errcap, "open /dev/net/tun: %s", strerror(errno)); return -1; }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    fl_strlcpy(ifr.ifr_name, name, IFNAMSIZ);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        snprintf(err, errcap, "TUNSETIFF %s: %s", name, strerror(errno));
        close(fd);
        return -1;
    }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    return fd;
}

static int nmcli_present(void) {
    return access("/usr/bin/nmcli", X_OK) == 0 || access("/bin/nmcli", X_OK) == 0;
}

/* add a route and remember how to delete it */
static int add_route(fl_net_state *st, const fl_cmd_runner *r, int v6, const char *net, const char *how) {
    int rc = fl_cmd_line(r, "ip%s route add %s %s", v6 ? " -6" : "", net, how);
    if (rc == 0) {
        char del[160];
        snprintf(del, sizeof del, "ip%s route del %s %s", v6 ? " -6" : "", net, how);
        fl_strlist_add(&st->added_routes, del);
    }
    return rc;
}

int fl_net_up(fl_net_state *st, const fl_net_plan *plan, const fl_gateway *gw, const fl_cmd_runner *r,
              int tun_fd_override, char *err, size_t errcap) {
    memset(st, 0, sizeof *st);
    st->tun_fd = -1;
    st->plan = *plan;
    strlist_copy(&st->plan.routes4, &plan->routes4);
    strlist_copy(&st->plan.routes6, &plan->routes6);
    strlist_copy(&st->plan.exclude4, &plan->exclude4);
    strlist_copy(&st->plan.dns_hosts4, &plan->dns_hosts4);
    if (gw) st->gw = *gw;

    if (tun_fd_override >= 0) {
        st->tun_fd = tun_fd_override;
    } else {
        if (nmcli_present()) fl_cmd_line(r, "nmcli device delete %s", FL_TUN_NAME);   /* may fail: fine */
        st->tun_fd = fl_tun_open(FL_TUN_NAME, err, errcap);
        if (st->tun_fd < 0) goto fail;
        st->own_fd = 1;
    }
    st->up = 1;
    if (plan->mtu > 0 && fl_cmd_line(r, "ip link set dev %s mtu %d", FL_TUN_NAME, plan->mtu)) {
        snprintf(err, errcap, "ip link set mtu failed"); goto fail;
    }
    if (fl_cmd_line(r, "ip addr add %s/%d dev %s", plan->ip, plan->prefix, FL_TUN_NAME)) {
        snprintf(err, errcap, "ip addr add %s/%d failed", plan->ip, plan->prefix); goto fail;
    }
    if (plan->ipv6[0]) fl_cmd_line(r, "ip -6 addr add %s dev %s", plan->ipv6, FL_TUN_NAME);
    if (fl_cmd_line(r, "ip link set %s up", FL_TUN_NAME)) { snprintf(err, errcap, "ip link set up failed"); goto fail; }

    /* protected routes: the gateway endpoint and excluded networks via the original route */
    char how[sizeof st->gw.gw + sizeof st->gw.dev + 16];   /* "via " + gw + " dev " + dev */
    if (st->gw.dev[0]) {
        if (st->gw.gw[0]) snprintf(how, sizeof how, "via %s dev %s", st->gw.gw, st->gw.dev);
        else snprintf(how, sizeof how, "dev %s", st->gw.dev);
        char ep[80];
        if (plan->endpoint[0] && fl_route_normalise(plan->endpoint, ep, sizeof ep) == 4)
            add_route(st, r, 0, ep, how);   /* may already exist: not fatal */
        for (int i = 0; i < plan->exclude4.n; i++) add_route(st, r, 0, plan->exclude4.v[i], how);
    }
    char dev[48];
    snprintf(dev, sizeof dev, "dev %s", FL_TUN_NAME);
    for (int i = 0; i < plan->routes4.n; i++) {
        if (add_route(st, r, 0, plan->routes4.v[i], dev)) {
            snprintf(err, errcap, "ip route add %s failed", plan->routes4.v[i]); goto fail;
        }
    }
    for (int i = 0; i < plan->dns_hosts4.n; i++)
        if (!fl_strlist_has(&plan->routes4, plan->dns_hosts4.v[i])) add_route(st, r, 0, plan->dns_hosts4.v[i], dev);
    for (int i = 0; i < plan->routes6.n; i++) add_route(st, r, 1, plan->routes6.v[i], dev);   /* v6 best effort */
    return 0;
fail:
    fl_net_down(st, r);
    return -1;
}

static void strlist_remove(fl_strlist *l, const char *s) {
    for (int i = 0; i < l->n; i++) {
        if (!strcmp(l->v[i], s)) {
            free(l->v[i]);
            memmove(&l->v[i], &l->v[i + 1], sizeof *l->v * (size_t)(l->n - i - 1));
            l->n--;
            return;
        }
    }
}

int fl_net_add_route(fl_net_state *st, const fl_cmd_runner *r, const char *route,
                     char *err, size_t errcap) {
    char net[96];
    int fam = fl_route_normalise(route, net, sizeof net);
    if (!fam) {
        if (err) snprintf(err, errcap, "not a route: %s", route ? route : "");
        return -1;
    }
    if (!st->up) {
        if (err) snprintf(err, errcap, "tunnel is not up");
        return -1;
    }
    fl_strlist *plan = fam == 6 ? &st->plan.routes6 : &st->plan.routes4;
    if (fl_strlist_has(plan, net)) return 0;
    char dev[48];
    snprintf(dev, sizeof dev, "dev %s", FL_TUN_NAME);
    if (add_route(st, r, fam == 6, net, dev)) {
        if (err) snprintf(err, errcap, "ip route add %s failed", net);
        return -1;
    }
    fl_strlist_add(plan, net);
    return 1;
}

int fl_net_remove_route(fl_net_state *st, const fl_cmd_runner *r, const char *route,
                        char *err, size_t errcap) {
    char net[96];
    int fam = fl_route_normalise(route, net, sizeof net);
    if (!fam) {
        if (err) snprintf(err, errcap, "not a route: %s", route ? route : "");
        return -1;
    }
    char del[160];
    snprintf(del, sizeof del, "ip%s route del %s dev %s", fam == 6 ? " -6" : "", net, FL_TUN_NAME);
    if (!fl_strlist_has(&st->added_routes, del)) return 0;   /* not added by us */
    if (fl_cmd_line(r, "%s", del)) {
        if (err) snprintf(err, errcap, "ip route del %s failed", net);
        return -1;
    }
    strlist_remove(&st->added_routes, del);
    strlist_remove(fam == 6 ? &st->plan.routes6 : &st->plan.routes4, net);
    return 1;
}

/* ------------------------------------------------------------ MTU probing */

static int mtu_clamp(int mtu) { return mtu < 576 ? 576 : mtu > 9000 ? 9000 : mtu; }

void fl_mtu_probe_init(fl_mtu_probe *p, int min_mtu, int max_mtu, int max_probes) {
    memset(p, 0, sizeof *p);
    p->lo = mtu_clamp(min_mtu);
    p->hi = mtu_clamp(max_mtu);
    if (p->hi < p->lo) p->hi = p->lo;
    p->max_probes = max_probes > 0 ? max_probes : 16;
}

int fl_mtu_probe_next(fl_mtu_probe *p) {
    if (p->done) return 0;
    if (p->probes >= p->max_probes || p->lo > p->hi) {
        p->done = 1;
        p->current = 0;
        return 0;
    }
    /* probe the top first (the common case: the configured MTU works),
     * then binary-search between best+1 and hi */
    p->current = p->probes == 0 ? p->hi : p->lo + (p->hi - p->lo) / 2;
    return p->current;
}

void fl_mtu_probe_report(fl_mtu_probe *p, int size, int success) {
    if (p->done || size <= 0) return;
    p->probes++;
    p->current = 0;
    if (success) {
        if (size > p->best) p->best = size;
        if (size >= p->hi) { p->done = 1; return; }
        if (size + 1 > p->lo) p->lo = size + 1;
    } else {
        if (size - 1 < p->hi) p->hi = size - 1;
    }
    if (p->lo > p->hi || p->probes >= p->max_probes) p->done = 1;
}

int fl_mtu_tunnel_for_path(int path_mtu, int ipv6_outer, int tcp_transport) {
    int overhead = (ipv6_outer ? 80 : 60) + (tcp_transport ? 4 : 0);
    return mtu_clamp(path_mtu - overhead);
}

int fl_mtu_tcp_mss(int mtu, int ipv6_inner) {
    int mss = mtu - (ipv6_inner ? 60 : 40);
    return mss < 0 ? 0 : mss;
}

void fl_net_down(fl_net_state *st, const fl_cmd_runner *r) {
    for (int i = st->added_routes.n - 1; i >= 0; i--) fl_cmd_line(r, "%s", st->added_routes.v[i]);
    fl_strlist_free(&st->added_routes);
    if (st->up) {
        fl_cmd_line(r, "ip addr del %s/%d dev %s", st->plan.ip, st->plan.prefix, FL_TUN_NAME);
        if (st->plan.ipv6[0]) fl_cmd_line(r, "ip -6 addr del %s dev %s", st->plan.ipv6, FL_TUN_NAME);
        fl_cmd_line(r, "ip link set %s down", FL_TUN_NAME);
    }
    if (st->tun_fd >= 0 && st->own_fd) close(st->tun_fd);   /* a non-persistent TUN disappears with its fd */
    st->tun_fd = -1;
    st->up = 0;
    st->own_fd = 0;
    fl_net_plan_free(&st->plan);
}
