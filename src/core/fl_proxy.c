/* fl_proxy.c - see fl_proxy.h */
#include "fl_proxy.h"
#include "fl_dns.h"
#include "fl_util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_CLIENTS   256
#define BUF_CAP       (32 * 1024)
#define HEAD_CAP      8192
#define T_HANDSHAKE   30000
#define T_RESOLVE     12000
#define T_CONNECT     35000
#define T_DNS_TRY     2000
#define DNS_PORT_BASE 33000

enum { C_FREE = 0, C_HELLO, C_SOCKS_REQ, C_HTTP_HEAD, C_RESOLVING, C_CONNECTING, C_RELAY };
enum { K_UNKNOWN = 0, K_SOCKS, K_HTTP_CONNECT, K_HTTP_PLAIN };

typedef struct pclient {
    int state, kind;
    int fd;                    /* local client */
    unsigned gen;
    long long deadline;
    uint8_t head[HEAD_CAP];
    size_t headlen;
    char host[256];
    uint16_t port;
    int v6;
    uint32_t ip4;              /* host order */
    struct in6_addr ip6;
    /* tunnel DNS */
    uint16_t dns_id;
    int dns_server;            /* index into vpn_dns */
    long long dns_deadline;
    /* remote */
    int via_tunnel;
    fl_ns_tcp *tcp;
    int rfd;
    uint8_t *up, *down;        /* client->remote, remote->client */
    size_t uplen, downlen;
    int client_eof, remote_eof, up_shut, down_shut;
    int failed;
} pclient;

/* resolver channel shared with helper threads (refcounted so a slow
 * getaddrinfo can outlive the proxy safely) */
typedef struct res_chan {
    pthread_mutex_t mu;
    int refs;
    int fd[2];                 /* [0] proxy reads, [1] threads write (SOCK_DGRAM pair) */
} res_chan;

typedef struct res_msg {
    int slot;
    unsigned gen;
    int ok;
    int v6;
    uint32_t ip4;
    struct in6_addr ip6;
} res_msg;

typedef struct res_job {
    res_chan *ch;
    int slot;
    unsigned gen;
    char host[256];
} res_job;

struct fl_proxy {
    fl_proxy_cfg cfg;
    pthread_t thread;
    int running;
    volatile int stop;
    int wake[2];
    int lfd;
    int pkt_fd;
    int port;
    fl_ns *ns;
    res_chan *rc;
    pclient *cl;
    unsigned gen_counter;
    pthread_mutex_t mu;        /* guards st */
    fl_proxy_stats st;
    uint8_t pkt[65536];
};

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void set_nonblock(int fd) {
    int f = fcntl(fd, F_GETFL, 0);
    if (f >= 0) fcntl(fd, F_SETFL, f | O_NONBLOCK);
}

void fl_proxy_cfg_free(fl_proxy_cfg *c) {
    fl_strlist_free(&c->routes4);
    fl_strlist_free(&c->vpn_dns);
    fl_strlist_free(&c->split_domains);
}

static void strlist_copy(fl_strlist *d, const fl_strlist *s) {
    memset(d, 0, sizeof *d);
    for (int i = 0; i < s->n; i++) fl_strlist_add(d, s->v[i]);
}

int fl_proxy_route_tunnel(const fl_proxy_cfg *cfg, uint32_t ip) {
    if (cfg->full) return 1;
    for (int i = 0; i < cfg->routes4.n; i++) if (fl_ipv4_in_cidr(ip, cfg->routes4.v[i])) return 1;
    for (int i = 0; i < cfg->vpn_dns.n; i++) if (fl_ipv4_in_cidr(ip, cfg->vpn_dns.v[i])) return 1;
    return !cfg->direct;
}

/* ------------------------------------------------------------ DNS (pure) */

int fl_dns_build_a_query(uint16_t id, const char *name, uint8_t *out, size_t cap) {
    size_t nl = strlen(name);
    if (!nl || nl > 253 || cap < 12 + nl + 2 + 4) return -1;
    size_t n = 0;
    out[n++] = (uint8_t)(id >> 8); out[n++] = (uint8_t)id;
    out[n++] = 0x01; out[n++] = 0x00;           /* RD */
    out[n++] = 0; out[n++] = 1;                 /* QDCOUNT */
    memset(out + n, 0, 6); n += 6;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0) { if (dot && !dot[1]) break; return -1; }
        if (l > 63) return -1;
        out[n++] = (uint8_t)l;
        memcpy(out + n, p, l);
        n += l;
        if (!dot) break;
        p = dot + 1;
    }
    out[n++] = 0;
    out[n++] = 0; out[n++] = 1;                 /* A */
    out[n++] = 0; out[n++] = 1;                 /* IN */
    return (int)n;
}

static int skip_name(const uint8_t *m, size_t n, size_t *off) {
    size_t o = *off;
    for (int guard = 0; guard < 128; guard++) {
        if (o >= n) return -1;
        uint8_t l = m[o];
        if ((l & 0xc0) == 0xc0) { if (o + 2 > n) return -1; *off = o + 2; return 0; }
        if (l == 0) { *off = o + 1; return 0; }
        o += 1 + (size_t)l;
    }
    return -1;
}

int fl_dns_parse_a_answer(const uint8_t *m, size_t n, uint16_t id, uint32_t *ip) {
    if (n < 12) return -1;
    if ((uint16_t)(m[0] << 8 | m[1]) != id) return -1;
    if (!(m[2] & 0x80) || (m[3] & 0x0f) != 0) return -1;   /* not a response / rcode != 0 */
    int qd = m[4] << 8 | m[5], an = m[6] << 8 | m[7];
    size_t off = 12;
    for (int i = 0; i < qd; i++) {
        if (skip_name(m, n, &off) || off + 4 > n) return -1;
        off += 4;
    }
    for (int i = 0; i < an; i++) {
        if (skip_name(m, n, &off) || off + 10 > n) return -1;
        int type = m[off] << 8 | m[off + 1], cls = m[off + 2] << 8 | m[off + 3];
        size_t rdl = (size_t)(m[off + 8] << 8 | m[off + 9]);
        off += 10;
        if (off + rdl > n) return -1;
        if (type == 1 && cls == 1 && rdl == 4) {
            *ip = (uint32_t)m[off] << 24 | (uint32_t)m[off + 1] << 16 | (uint32_t)m[off + 2] << 8 | m[off + 3];
            return 0;
        }
        off += rdl;
    }
    return -1;
}

/* ------------------------------------------------------------ resolver threads */

static void chan_unref(res_chan *ch) {
    pthread_mutex_lock(&ch->mu);
    int last = --ch->refs == 0;
    pthread_mutex_unlock(&ch->mu);
    if (!last) return;
    close(ch->fd[0]);
    close(ch->fd[1]);
    pthread_mutex_destroy(&ch->mu);
    free(ch);
}

static void *resolver_main(void *arg) {
    res_job *j = arg;
    res_msg m;
    memset(&m, 0, sizeof m);
    m.slot = j->slot;
    m.gen = j->gen;
    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(j->host, NULL, &hints, &ai) == 0 && ai) {
        struct addrinfo *pick = NULL;
        for (struct addrinfo *a = ai; a; a = a->ai_next) if (a->ai_family == AF_INET) { pick = a; break; }
        if (!pick) pick = ai;
        if (pick->ai_family == AF_INET) {
            m.ok = 1;
            m.ip4 = ntohl(((struct sockaddr_in *)pick->ai_addr)->sin_addr.s_addr);
        } else if (pick->ai_family == AF_INET6) {
            m.ok = 1;
            m.v6 = 1;
            m.ip6 = ((struct sockaddr_in6 *)pick->ai_addr)->sin6_addr;
        }
        freeaddrinfo(ai);
    }
    send(j->ch->fd[1], &m, sizeof m, MSG_NOSIGNAL | MSG_DONTWAIT);
    chan_unref(j->ch);
    free(j);
    return NULL;
}

static int resolve_async(fl_proxy *p, int slot) {
    res_job *j = calloc(1, sizeof *j);
    if (!j) return -1;
    j->ch = p->rc;
    j->slot = slot;
    j->gen = p->cl[slot].gen;
    fl_strlcpy(j->host, p->cl[slot].host, sizeof j->host);
    pthread_mutex_lock(&p->rc->mu);
    p->rc->refs++;
    pthread_mutex_unlock(&p->rc->mu);
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    pthread_t th;
    int rc = pthread_create(&th, &at, resolver_main, j);
    pthread_attr_destroy(&at);
    if (rc) { chan_unref(p->rc); free(j); return -1; }
    return 0;
}

/* ------------------------------------------------------------ client helpers */

static void stat_add(fl_proxy *p, uint64_t *field) {
    pthread_mutex_lock(&p->mu);
    (*field)++;
    pthread_mutex_unlock(&p->mu);
}

static void client_close(fl_proxy *p, pclient *c) {
    long long now = now_ms();
    if (c->tcp) {
        int clean = c->remote_eof && c->up_shut;
        fl_ns_tcp_release(c->tcp, clean, now);
        c->tcp = NULL;
    }
    if (c->rfd >= 0) close(c->rfd);
    if (c->fd >= 0) close(c->fd);
    if (c->failed) stat_add(p, &p->st.conns_failed);
    free(c->up);
    free(c->down);
    fl_secure_zero(c->head, sizeof c->head);
    memset(c, 0, sizeof *c);
    c->fd = c->rfd = -1;
    c->state = C_FREE;
}

static void queue_down(pclient *c, const void *d, size_t n) {
    if (n > BUF_CAP - c->downlen) n = BUF_CAP - c->downlen;
    memcpy(c->down + c->downlen, d, n);
    c->downlen += n;
}

/* flush pending reply bytes then close (best effort, non-blocking) */
static void client_fail(fl_proxy *p, pclient *c, const void *reply, size_t n) {
    c->failed = 1;
    if (reply && n && c->fd >= 0) {
        ssize_t w = send(c->fd, reply, n, MSG_NOSIGNAL | MSG_DONTWAIT);
        (void)w;
    }
    client_close(p, c);
}

static void socks_reply(pclient *c, uint8_t rep, uint32_t bind_ip, uint16_t bind_port, uint8_t *out, size_t *n) {
    (void)c;
    out[0] = 5; out[1] = rep; out[2] = 0; out[3] = 1;
    out[4] = (uint8_t)(bind_ip >> 24); out[5] = (uint8_t)(bind_ip >> 16);
    out[6] = (uint8_t)(bind_ip >> 8); out[7] = (uint8_t)bind_ip;
    out[8] = (uint8_t)(bind_port >> 8); out[9] = (uint8_t)bind_port;
    *n = 10;
}

static void fail_reply(fl_proxy *p, pclient *c, int err) {
    if (c->kind == K_SOCKS) {
        uint8_t rep = err == ECONNREFUSED ? 5 : err == ENETUNREACH ? 3 : err == EAFNOSUPPORT ? 8
                    : err == EHOSTUNREACH || err == ETIMEDOUT ? 4 : 1;
        uint8_t r[10];
        size_t n;
        socks_reply(c, rep, 0, 0, r, &n);
        client_fail(p, c, r, n);
    } else if (c->kind == K_HTTP_CONNECT || c->kind == K_HTTP_PLAIN) {
        static const char msg[] = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        client_fail(p, c, msg, sizeof msg - 1);
    } else {
        client_fail(p, c, NULL, 0);
    }
}

static void connected_ok(fl_proxy *p, pclient *c) {
    if (c->kind == K_SOCKS) {
        uint8_t r[10];
        size_t n;
        uint32_t bip = c->via_tunnel ? p->cfg.tun_ip : 0;
        uint16_t bport = c->via_tunnel && c->tcp ? fl_ns_tcp_local_port(c->tcp) : 0;
        socks_reply(c, 0, bip, bport, r, &n);
        queue_down(c, r, n);
    } else if (c->kind == K_HTTP_CONNECT) {
        static const char ok[] = "HTTP/1.1 200 Connection established\r\n\r\n";
        queue_down(c, ok, sizeof ok - 1);
    }
    c->state = C_RELAY;
    stat_add(p, c->via_tunnel ? &p->st.conns_tunnel : &p->st.conns_direct);
}

static void start_connect(fl_proxy *p, pclient *c) {
    long long now = now_ms();
    c->deadline = now + T_CONNECT;
    c->state = C_CONNECTING;
    if (!c->v6 && fl_proxy_route_tunnel(&p->cfg, c->ip4)) {
        c->via_tunnel = 1;
        c->tcp = fl_ns_tcp_connect(p->ns, c->ip4, c->port, now);
        if (!c->tcp) fail_reply(p, c, ENOMEM);
        return;
    }
    if (c->v6 && !p->cfg.direct && !p->cfg.full) { fail_reply(p, c, EAFNOSUPPORT); return; }
    if (c->v6 && p->cfg.full) { fail_reply(p, c, EAFNOSUPPORT); return; }   /* tunnel is IPv4-only here */
    struct sockaddr_storage ss;
    socklen_t sl;
    memset(&ss, 0, sizeof ss);
    if (c->v6) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;
        a->sin6_family = AF_INET6;
        a->sin6_addr = c->ip6;
        a->sin6_port = htons(c->port);
        sl = sizeof *a;
    } else {
        struct sockaddr_in *a = (struct sockaddr_in *)&ss;
        a->sin_family = AF_INET;
        a->sin_addr.s_addr = htonl(c->ip4);
        a->sin_port = htons(c->port);
        sl = sizeof *a;
    }
    c->via_tunnel = 0;
    c->rfd = socket(ss.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (c->rfd < 0) { fail_reply(p, c, errno); return; }
    set_nonblock(c->rfd);
    int one = 1;
    setsockopt(c->rfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (connect(c->rfd, (struct sockaddr *)&ss, sl) < 0 && errno != EINPROGRESS) fail_reply(p, c, errno);
}

static int use_tunnel_dns(const fl_proxy *p, const char *name) {
    if (p->cfg.vpn_dns.n == 0) return 0;
    if (p->cfg.full || p->cfg.split_domains.n == 0) return 1;
    return fl_dns_domain_match(name, &p->cfg.split_domains);
}

static int dns_server_ip(const fl_proxy *p, int idx, uint32_t *ip) {
    if (idx < 0 || idx >= p->cfg.vpn_dns.n) return -1;
    struct in_addr a;
    if (inet_pton(AF_INET, p->cfg.vpn_dns.v[idx], &a) != 1) return -1;
    *ip = ntohl(a.s_addr);
    return 0;
}

static void dns_send(fl_proxy *p, pclient *c, int slot) {
    uint32_t srv;
    while (c->dns_server < p->cfg.vpn_dns.n && dns_server_ip(p, c->dns_server, &srv)) c->dns_server++;
    if (c->dns_server >= p->cfg.vpn_dns.n) {
        /* tunnel DNS exhausted: system resolver */
        c->dns_deadline = 0;
        if (resolve_async(p, slot)) fail_reply(p, c, EHOSTUNREACH);
        return;
    }
    uint8_t q[300];
    uint8_t r[2];
    fl_random_bytes(r, 2);
    c->dns_id = (uint16_t)(r[0] << 8 | r[1]);
    int n = fl_dns_build_a_query(c->dns_id, c->host, q, sizeof q);
    if (n < 0) { fail_reply(p, c, EHOSTUNREACH); return; }
    fl_ns_udp_send(p->ns, (uint16_t)(DNS_PORT_BASE + slot), srv,
                   (uint16_t)(p->cfg.dns_port ? p->cfg.dns_port : 53), q, (size_t)n);
    c->dns_deadline = now_ms() + T_DNS_TRY;
}

static void on_udp(void *user, uint16_t lport, uint32_t src, uint16_t sport, const uint8_t *d, size_t n) {
    (void)src;
    (void)sport;
    fl_proxy *p = user;
    if (lport < DNS_PORT_BASE || lport >= DNS_PORT_BASE + MAX_CLIENTS) return;
    int slot = lport - DNS_PORT_BASE;
    pclient *c = &p->cl[slot];
    if (c->state != C_RESOLVING || !c->dns_deadline) return;
    uint32_t ip;
    if (fl_dns_parse_a_answer(d, n, c->dns_id, &ip) == 0) {
        c->dns_deadline = 0;
        c->ip4 = ip;
        c->v6 = 0;
        start_connect(p, c);
    } else if (n >= 2 && (uint16_t)(d[0] << 8 | d[1]) == c->dns_id) {
        /* NXDOMAIN / no A from VPN DNS: try the system resolver */
        c->dns_server = p->cfg.vpn_dns.n;
        dns_send(p, c, slot);
    }
}

/* the target is known (host/ip + port): resolve or connect */
static void start_target(fl_proxy *p, pclient *c, int slot) {
    struct in_addr a4;
    if (!c->v6 && c->host[0] && inet_pton(AF_INET, c->host, &a4) == 1) {
        c->ip4 = ntohl(a4.s_addr);
        c->host[0] = 0;
    } else if (!c->v6 && c->host[0] && inet_pton(AF_INET6, c->host, &c->ip6) == 1) {
        c->v6 = 1;
        c->host[0] = 0;
    }
    if (!c->host[0]) { start_connect(p, c); return; }
    c->state = C_RESOLVING;
    c->deadline = now_ms() + T_RESOLVE;
    if (use_tunnel_dns(p, c->host)) {
        c->dns_server = 0;
        dns_send(p, c, slot);
    } else if (resolve_async(p, slot)) {
        fail_reply(p, c, EHOSTUNREACH);
    }
}

/* ------------------------------------------------------------ protocol parsing */

static void consume_head(pclient *c, size_t n) {
    memmove(c->head, c->head + n, c->headlen - n);
    c->headlen -= n;
}

/* SOCKS5 greeting + request. 1 progressed, 0 need more, -1 closed */
static int socks_step(fl_proxy *p, pclient *c, int slot) {
    if (c->state == C_HELLO) {
        if (c->headlen < 2) return 0;
        size_t nm = c->head[1];
        if (c->headlen < 2 + nm) return 0;
        int none = 0;
        for (size_t i = 0; i < nm; i++) if (c->head[2 + i] == 0) none = 1;
        consume_head(c, 2 + nm);
        if (!none) {
            static const uint8_t no[2] = { 5, 0xff };
            client_fail(p, c, no, 2);
            return -1;
        }
        static const uint8_t yes[2] = { 5, 0 };
        if (send(c->fd, yes, 2, MSG_NOSIGNAL) != 2) { client_close(p, c); return -1; }
        c->state = C_SOCKS_REQ;
    }
    if (c->headlen < 5) return 0;
    if (c->head[0] != 5) { client_fail(p, c, NULL, 0); return -1; }
    uint8_t cmd = c->head[1], atyp = c->head[3];
    size_t need;
    if (atyp == 1) need = 4 + 4 + 2;
    else if (atyp == 4) need = 4 + 16 + 2;
    else if (atyp == 3) need = 4 + 1 + (size_t)c->head[4] + 2;
    else {
        uint8_t r[10]; size_t n;
        socks_reply(c, 8, 0, 0, r, &n);
        client_fail(p, c, r, n);
        return -1;
    }
    if (c->headlen < need) return 0;
    if (cmd != 1) {
        uint8_t r[10]; size_t n;
        socks_reply(c, 7, 0, 0, r, &n);
        client_fail(p, c, r, n);
        return -1;
    }
    if (atyp == 1) {
        c->ip4 = (uint32_t)c->head[4] << 24 | (uint32_t)c->head[5] << 16 | (uint32_t)c->head[6] << 8 | c->head[7];
        c->host[0] = 0;
    } else if (atyp == 4) {
        memcpy(&c->ip6, c->head + 4, 16);
        c->v6 = 1;
        c->host[0] = 0;
    } else {
        size_t l = c->head[4];
        if (l == 0) { client_fail(p, c, NULL, 0); return -1; }
        memcpy(c->host, c->head + 5, l);
        c->host[l] = 0;
    }
    c->port = (uint16_t)(c->head[need - 2] << 8 | c->head[need - 1]);
    consume_head(c, need);
    c->kind = K_SOCKS;
    /* bytes the client pipelined after the request go upstream */
    if (c->headlen) {
        memcpy(c->up, c->head, c->headlen);
        c->uplen = c->headlen;
        c->headlen = 0;
    }
    start_target(p, c, slot);
    return 1;
}

static int split_hostport(const char *in, size_t len, char *host, size_t hcap, uint16_t *port, uint16_t defport) {
    char tmp[300];
    if (len >= sizeof tmp) return -1;
    memcpy(tmp, in, len);
    tmp[len] = 0;
    char *h = tmp, *ps = NULL;
    if (*h == '[') {
        char *rb = strchr(h, ']');
        if (!rb) return -1;
        *rb = 0;
        h++;
        if (rb[1] == ':') ps = rb + 2;
    } else {
        char *colon = strrchr(h, ':');
        if (colon) { *colon = 0; ps = colon + 1; }
    }
    long pt = defport;
    if (ps) {
        char *end = NULL;
        pt = strtol(ps, &end, 10);
        if (end == ps || *end || pt <= 0 || pt > 65535) return -1;
    }
    if (!*h) return -1;
    fl_strlcpy(host, h, hcap);
    *port = (uint16_t)pt;
    return 0;
}

static int http_step(fl_proxy *p, pclient *c, int slot) {
    uint8_t *end = NULL;
    for (size_t i = 3; i < c->headlen; i++)
        if (!memcmp(c->head + i - 3, "\r\n\r\n", 4)) { end = c->head + i + 1; break; }
    if (!end) {
        if (c->headlen >= HEAD_CAP) {
            static const char big[] = "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n";
            client_fail(p, c, big, sizeof big - 1);
            return -1;
        }
        return 0;
    }
    size_t hlen = (size_t)(end - c->head);
    char *line_end = memchr(c->head, '\r', hlen);
    char method[16], target[2048], ver[16];
    size_t ll = (size_t)((uint8_t *)line_end - c->head);
    char line[2100];
    if (ll >= sizeof line) { fail_reply(p, c, EINVAL); return -1; }
    memcpy(line, c->head, ll);
    line[ll] = 0;
    if (sscanf(line, "%15s %2047s %15s", method, target, ver) != 3) {
        static const char bad[] = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
        client_fail(p, c, bad, sizeof bad - 1);
        return -1;
    }
    if (!strcasecmp(method, "CONNECT")) {
        c->kind = K_HTTP_CONNECT;
        if (split_hostport(target, strlen(target), c->host, sizeof c->host, &c->port, 443)) {
            static const char bad[] = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
            client_fail(p, c, bad, sizeof bad - 1);
            return -1;
        }
        size_t rest = c->headlen - hlen;
        if (rest) memcpy(c->up, c->head + hlen, rest);
        c->uplen = rest;
        c->headlen = 0;
        start_target(p, c, slot);
        return 1;
    }
    /* absolute-form plain HTTP */
    if (strncasecmp(target, "http://", 7)) {
        static const char bad[] = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        client_fail(p, c, bad, sizeof bad - 1);
        return -1;
    }
    c->kind = K_HTTP_PLAIN;
    const char *auth = target + 7;
    const char *path = strchr(auth, '/');
    size_t alen = path ? (size_t)(path - auth) : strlen(auth);
    const char *at = memchr(auth, '@', alen);   /* drop userinfo */
    if (at) { alen -= (size_t)(at + 1 - auth); auth = at + 1; }
    if (split_hostport(auth, alen, c->host, sizeof c->host, &c->port, 80)) {
        static const char bad[] = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
        client_fail(p, c, bad, sizeof bad - 1);
        return -1;
    }
    /* rewrite the head: origin-form, no Proxy-* headers, Connection: close */
    fl_buf b = {0};
    fl_buf_printf(&b, "%s %s %s\r\n", method, path ? path : "/", ver);
    const char *h = (const char *)c->head + ll + 2;
    const char *hend = (const char *)c->head + hlen - 2;
    while (h < hend) {
        const char *e = memchr(h, '\r', (size_t)(hend - h));
        if (!e) e = hend;
        size_t l = (size_t)(e - h);
        int drop = (l >= 6 && !strncasecmp(h, "proxy-", 6)) || (l >= 11 && !strncasecmp(h, "connection:", 11)) ||
                   (l >= 11 && !strncasecmp(h, "keep-alive:", 11));
        if (!drop && l) { fl_buf_append(&b, h, l); fl_buf_puts(&b, "\r\n"); }
        h = e + 2;
    }
    fl_buf_puts(&b, "Connection: close\r\n\r\n");
    size_t rest = c->headlen - hlen;
    if (b.len + rest > BUF_CAP) { fl_buf_free(&b); fail_reply(p, c, EINVAL); return -1; }
    memcpy(c->up, b.data, b.len);
    memcpy(c->up + b.len, c->head + hlen, rest);
    c->uplen = b.len + rest;
    fl_buf_free(&b);
    c->headlen = 0;
    start_target(p, c, slot);
    return 1;
}

/* ------------------------------------------------------------ per-client pump */

static void pump(fl_proxy *p, pclient *c, int slot) {
    long long now = now_ms();
    if (c->state == C_HELLO || c->state == C_SOCKS_REQ || c->state == C_HTTP_HEAD) {
        if (c->headlen < HEAD_CAP) {
            ssize_t r = recv(c->fd, c->head + c->headlen, HEAD_CAP - c->headlen, MSG_DONTWAIT);
            if (r == 0) { client_close(p, c); return; }
            if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) { client_close(p, c); return; }
            if (r > 0) c->headlen += (size_t)r;
        }
        if (c->state == C_HELLO && c->headlen) {
            if (c->head[0] == 5) c->kind = K_SOCKS;
            else { c->kind = K_HTTP_PLAIN; c->state = C_HTTP_HEAD; }
        }
        if (c->kind == K_SOCKS && (c->state == C_HELLO || c->state == C_SOCKS_REQ)) {
            if (socks_step(p, c, slot) < 0) return;
        } else if (c->state == C_HTTP_HEAD) {
            if (http_step(p, c, slot) < 0) return;
        }
        if (c->state != C_FREE && now > c->deadline && c->state <= C_HTTP_HEAD) { client_close(p, c); return; }
        return;
    }
    if (c->state == C_RESOLVING) {
        if (c->dns_deadline && now >= c->dns_deadline) {
            c->dns_server++;
            dns_send(p, c, slot);
            if (c->state == C_FREE) return;
        }
        if (now > c->deadline) fail_reply(p, c, EHOSTUNREACH);
        return;
    }
    if (c->state == C_CONNECTING) {
        if (c->via_tunnel) {
            if (fl_ns_tcp_connected(c->tcp)) connected_ok(p, c);
            else if (fl_ns_tcp_error(c->tcp) || fl_ns_tcp_get_state(c->tcp) == FL_TCP_CLOSED) {
                fail_reply(p, c, fl_ns_tcp_error(c->tcp) ? fl_ns_tcp_error(c->tcp) : ECONNREFUSED);
                return;
            }
        } else {
            struct pollfd pf = { c->rfd, POLLOUT, 0 };
            if (poll(&pf, 1, 0) > 0) {
                int soerr = 0;
                socklen_t sl = sizeof soerr;
                getsockopt(c->rfd, SOL_SOCKET, SO_ERROR, &soerr, &sl);
                if (soerr) { fail_reply(p, c, soerr); return; }
                connected_ok(p, c);
            }
        }
        if (c->state == C_CONNECTING) {
            if (now > c->deadline) fail_reply(p, c, ETIMEDOUT);
            return;
        }
    }
    /* ---- relay */
    /* client -> up */
    if (!c->client_eof && c->uplen < BUF_CAP) {
        ssize_t r = recv(c->fd, c->up + c->uplen, BUF_CAP - c->uplen, MSG_DONTWAIT);
        if (r == 0) c->client_eof = 1;
        else if (r > 0) c->uplen += (size_t)r;
        else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) { client_close(p, c); return; }
    }
    /* up -> remote */
    if (c->uplen) {
        size_t w = 0;
        if (c->via_tunnel) w = fl_ns_tcp_write(c->tcp, c->up, c->uplen, now);
        else {
            ssize_t s = send(c->rfd, c->up, c->uplen, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (s > 0) w = (size_t)s;
            else if (s < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) { client_close(p, c); return; }
        }
        if (w) { memmove(c->up, c->up + w, c->uplen - w); c->uplen -= w; }
    }
    if (c->client_eof && !c->uplen && !c->up_shut) {
        if (c->via_tunnel) fl_ns_tcp_shutdown(c->tcp, now);
        else shutdown(c->rfd, SHUT_WR);
        c->up_shut = 1;
    }
    /* remote -> down */
    if (!c->remote_eof && c->downlen < BUF_CAP) {
        if (c->via_tunnel) {
            size_t r = fl_ns_tcp_read(c->tcp, c->down + c->downlen, BUF_CAP - c->downlen, now);
            c->downlen += r;
            if (fl_ns_tcp_eof(c->tcp)) c->remote_eof = 1;
            else if (fl_ns_tcp_error(c->tcp) || fl_ns_tcp_get_state(c->tcp) == FL_TCP_CLOSED) {
                if (!fl_ns_tcp_readable(c->tcp)) { client_close(p, c); return; }
            }
        } else {
            ssize_t r = recv(c->rfd, c->down + c->downlen, BUF_CAP - c->downlen, MSG_DONTWAIT);
            if (r == 0) c->remote_eof = 1;
            else if (r > 0) c->downlen += (size_t)r;
            else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) { client_close(p, c); return; }
        }
    }
    /* down -> client */
    if (c->downlen) {
        ssize_t s = send(c->fd, c->down, c->downlen, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (s > 0) { memmove(c->down, c->down + s, c->downlen - (size_t)s); c->downlen -= (size_t)s; }
        else if (s < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) { client_close(p, c); return; }
    }
    if (c->remote_eof && !c->downlen && !c->down_shut) {
        shutdown(c->fd, SHUT_WR);
        c->down_shut = 1;
    }
    if (c->up_shut && c->down_shut) {
        /* tunnel: wait until our FIN and data are acknowledged (or linger in the stack) */
        client_close(p, c);
    }
}

/* ------------------------------------------------------------ loop */

static void ns_out(void *user, const uint8_t *pkt, size_t n) {
    fl_proxy *p = user;
    ssize_t w = send(p->pkt_fd, pkt, n, MSG_NOSIGNAL | MSG_DONTWAIT);
    (void)w;   /* a full queue drops the packet; TCP retransmits */
}

static void accept_clients(fl_proxy *p) {
    for (;;) {
        int fd = accept(p->lfd, NULL, NULL);
        if (fd < 0) return;
        int slot = -1;
        for (int i = 0; i < MAX_CLIENTS; i++) if (p->cl[i].state == C_FREE) { slot = i; break; }
        pclient *c = slot >= 0 ? &p->cl[slot] : NULL;
        if (c) {
            c->up = malloc(BUF_CAP);
            c->down = malloc(BUF_CAP);
        }
        if (!c || !c->up || !c->down) {
            if (c) { free(c->up); free(c->down); c->up = c->down = NULL; }
            close(fd);
            continue;
        }
        set_nonblock(fd);
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        c->fd = fd;
        c->rfd = -1;
        c->state = C_HELLO;
        c->gen = ++p->gen_counter;
        c->deadline = now_ms() + T_HANDSHAKE;
        stat_add(p, &p->st.conns_total);
    }
}

static void read_resolver(fl_proxy *p) {
    res_msg m;
    while (recv(p->rc->fd[0], &m, sizeof m, MSG_DONTWAIT) == (ssize_t)sizeof m) {
        if (m.slot < 0 || m.slot >= MAX_CLIENTS) continue;
        pclient *c = &p->cl[m.slot];
        if (c->state != C_RESOLVING || c->gen != m.gen) continue;
        if (!m.ok) { fail_reply(p, c, EHOSTUNREACH); continue; }
        c->v6 = m.v6;
        c->ip4 = m.ip4;
        c->ip6 = m.ip6;
        start_connect(p, c);
    }
}

static void *proxy_main(void *arg) {
    fl_proxy *p = arg;
    struct pollfd *pf = calloc(4 + 2 * MAX_CLIENTS, sizeof *pf);
    if (!pf) return NULL;
    while (!p->stop) {
        int n = 0;
        pf[n++] = (struct pollfd){ p->wake[0], POLLIN, 0 };
        pf[n++] = (struct pollfd){ p->lfd, POLLIN, 0 };
        pf[n++] = (struct pollfd){ p->pkt_fd, POLLIN, 0 };
        pf[n++] = (struct pollfd){ p->rc->fd[0], POLLIN, 0 };
        long long now = now_ms();
        long long next = now + 250;
        for (int i = 0; i < MAX_CLIENTS; i++) {
            pclient *c = &p->cl[i];
            if (c->state == C_FREE) continue;
            short ev = 0;
            if (c->state <= C_HTTP_HEAD || (c->state == C_RELAY && !c->client_eof && c->uplen < BUF_CAP)) ev |= POLLIN;
            if (c->downlen) ev |= POLLOUT;
            if (ev) pf[n++] = (struct pollfd){ c->fd, ev, 0 };
            if (c->rfd >= 0) {
                short rev = 0;
                if (c->state == C_CONNECTING || c->uplen) rev |= POLLOUT;
                if (c->state == C_RELAY && !c->remote_eof && c->downlen < BUF_CAP) rev |= POLLIN;
                if (rev) pf[n++] = (struct pollfd){ c->rfd, rev, 0 };
            }
            if (c->deadline && c->deadline < next) next = c->deadline;
            if (c->dns_deadline && c->dns_deadline < next) next = c->dns_deadline;
        }
        long long nd = fl_ns_next_deadline(p->ns);
        if (nd > 0 && nd < next) next = nd;
        int timeout = (int)(next - now);
        if (timeout < 0) timeout = 0;
        if (poll(pf, (nfds_t)n, timeout) < 0 && errno != EINTR) break;
        if (pf[0].revents & POLLIN) {
            char b[64];
            while (read(p->wake[0], b, sizeof b) > 0) {}
        }
        if (p->stop) break;
        now = now_ms();
        for (int k = 0; k < 256; k++) {
            ssize_t r = recv(p->pkt_fd, p->pkt, sizeof p->pkt, MSG_DONTWAIT);
            if (r <= 0) break;
            fl_ns_input(p->ns, p->pkt, (size_t)r, now);
        }
        fl_ns_tick(p->ns, now);
        accept_clients(p);
        read_resolver(p);
        int active = 0;
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (p->cl[i].state == C_FREE) continue;
            pump(p, &p->cl[i], i);
            if (p->cl[i].state != C_FREE) active++;
        }
        pthread_mutex_lock(&p->mu);
        p->st.active = active;
        fl_ns_stats_get(p->ns, &p->st.ns);
        pthread_mutex_unlock(&p->mu);
    }
    free(pf);
    return NULL;
}

/* ------------------------------------------------------------ API */

fl_proxy *fl_proxy_start(const fl_proxy_cfg *cfg, int pkt_fd, char *err, size_t errcap) {
    fl_proxy *p = calloc(1, sizeof *p);
    if (!p) { snprintf(err, errcap, "out of memory"); close(pkt_fd); return NULL; }
    p->wake[0] = p->wake[1] = p->lfd = -1;
    p->pkt_fd = pkt_fd;
    p->cfg = *cfg;
    strlist_copy(&p->cfg.routes4, &cfg->routes4);
    strlist_copy(&p->cfg.vpn_dns, &cfg->vpn_dns);
    strlist_copy(&p->cfg.split_domains, &cfg->split_domains);
    p->cfg.listen_ip = NULL;
    pthread_mutex_init(&p->mu, NULL);
    p->cl = calloc(MAX_CLIENTS, sizeof *p->cl);
    p->rc = calloc(1, sizeof *p->rc);
    if (!p->cl || !p->rc) { snprintf(err, errcap, "out of memory"); goto fail; }
    for (int i = 0; i < MAX_CLIENTS; i++) p->cl[i].fd = p->cl[i].rfd = -1;
    pthread_mutex_init(&p->rc->mu, NULL);
    p->rc->refs = 1;
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, p->rc->fd)) {
        snprintf(err, errcap, "socketpair: %s", strerror(errno));
        pthread_mutex_destroy(&p->rc->mu);
        free(p->rc);
        p->rc = NULL;
        goto fail;
    }
    set_nonblock(p->rc->fd[0]);
    if (pipe(p->wake)) { snprintf(err, errcap, "pipe: %s", strerror(errno)); goto fail; }
    set_nonblock(p->wake[0]);
    set_nonblock(p->wake[1]);
    set_nonblock(pkt_fd);

    const char *lip = cfg->listen_ip && *cfg->listen_ip ? cfg->listen_ip : "127.0.0.1";
    struct sockaddr_storage ss;
    socklen_t sl;
    memset(&ss, 0, sizeof ss);
    struct sockaddr_in *a4 = (struct sockaddr_in *)&ss;
    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ss;
    if (inet_pton(AF_INET, lip, &a4->sin_addr) == 1) {
        a4->sin_family = AF_INET;
        a4->sin_port = htons((uint16_t)cfg->port);
        sl = sizeof *a4;
    } else if (inet_pton(AF_INET6, lip, &a6->sin6_addr) == 1) {
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons((uint16_t)cfg->port);
        sl = sizeof *a6;
    } else {
        snprintf(err, errcap, "proxy_listen \"%s\" is not an IP address", lip);
        goto fail;
    }
    p->lfd = socket(ss.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int one = 1;
    if (p->lfd < 0 || setsockopt(p->lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) ||
        bind(p->lfd, (struct sockaddr *)&ss, sl) || listen(p->lfd, 64)) {
        snprintf(err, errcap, "cannot listen on %s:%d: %s", lip, cfg->port, strerror(errno));
        goto fail;
    }
    set_nonblock(p->lfd);
    socklen_t bl = sizeof ss;
    getsockname(p->lfd, (struct sockaddr *)&ss, &bl);
    p->port = ss.ss_family == AF_INET ? ntohs(a4->sin_port) : ntohs(a6->sin6_port);

    p->ns = fl_ns_new(cfg->tun_ip, cfg->mtu > 0 ? cfg->mtu : 1400, ns_out, p);
    if (!p->ns) { snprintf(err, errcap, "out of memory"); goto fail; }
    fl_ns_set_udp_handler(p->ns, on_udp, p);
    if (pthread_create(&p->thread, NULL, proxy_main, p)) {
        snprintf(err, errcap, "cannot start the proxy thread");
        goto fail;
    }
    p->running = 1;
    return p;
fail:
    fl_proxy_stop(p);
    return NULL;
}

void fl_proxy_stop(fl_proxy *p) {
    if (!p) return;
    if (p->running) {
        p->stop = 1;
        ssize_t w = write(p->wake[1], "x", 1);
        (void)w;
        pthread_join(p->thread, NULL);
        p->running = 0;
    }
    if (p->cl) {
        for (int i = 0; i < MAX_CLIENTS; i++) if (p->cl[i].state != C_FREE) client_close(p, &p->cl[i]);
        free(p->cl);
    }
    fl_ns_free(p->ns);
    if (p->rc) chan_unref(p->rc);
    if (p->lfd >= 0) close(p->lfd);
    if (p->wake[0] >= 0) close(p->wake[0]);
    if (p->wake[1] >= 0) close(p->wake[1]);
    if (p->pkt_fd >= 0) close(p->pkt_fd);
    fl_proxy_cfg_free(&p->cfg);
    pthread_mutex_destroy(&p->mu);
    free(p);
}

int fl_proxy_port(const fl_proxy *p) { return p ? p->port : 0; }

void fl_proxy_stats_get(fl_proxy *p, fl_proxy_stats *out) {
    memset(out, 0, sizeof *out);
    if (!p) return;
    pthread_mutex_lock(&p->mu);
    *out = p->st;
    pthread_mutex_unlock(&p->mu);
}
