/* DNS (resolv.conf + proxy on unprivileged ports) and the end-to-end fl_vpn
 * connect/disconnect against an in-process gateway. */
#include "test.h"
#include "mock_http.h"
#include "fl_api.h"
#include "fl_crypto.h"
#include "fl_dns.h"
#include "fl_util.h"
#include "fl_vpn.h"
#include "fl_wg_crypto.h"
#include "fl_wg_noise.h"
#include "fl_wg_transport.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    char *b = calloc(1, 8192);
    size_t n = fread(b, 1, 8191, f);
    b[n] = 0;
    fclose(f);
    return b;
}

static void spit(const char *path, const char *s) {
    FILE *f = fopen(path, "wb");
    if (f) { fputs(s, f); fclose(f); }
}

static int free_udp_port(const char *ip) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET;
    inet_pton(AF_INET, ip, &a.sin_addr);
    bind(fd, (struct sockaddr *)&a, sizeof a);
    socklen_t l = sizeof a;
    getsockname(fd, (struct sockaddr *)&a, &l);
    close(fd);
    return ntohs(a.sin_port);
}

static int udp_bind(const char *ip, int port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &a.sin_addr);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) { close(fd); return -1; }
    return fd;
}

/* DNS query for name with the given id */
static size_t make_query(uint16_t id, const char *name, uint8_t *out) {
    memset(out, 0, 12);
    out[0] = (uint8_t)(id >> 8); out[1] = (uint8_t)id;
    out[2] = 0x01; out[5] = 1;                  /* RD, QDCOUNT=1 */
    size_t o = 12;
    char tmp[256];
    fl_strlcpy(tmp, name, sizeof tmp);
    for (char *t = strtok(tmp, "."); t; t = strtok(NULL, ".")) {
        size_t l = strlen(t);
        out[o++] = (uint8_t)l;
        memcpy(out + o, t, l);
        o += l;
    }
    out[o++] = 0;
    out[o++] = 0; out[o++] = 1; out[o++] = 0; out[o++] = 1;   /* A IN */
    return o;
}

/* turn a query into an answer with one A record (10.1.2.3) */
static size_t make_answer(const uint8_t *q, size_t ql, uint8_t *out) {
    memcpy(out, q, ql);
    out[2] |= 0x80;                 /* QR */
    out[6] = 0; out[7] = 1;         /* ANCOUNT=1 */
    uint8_t *a = out + ql;
    a[0] = 0xC0; a[1] = 0x0C;       /* name pointer to the question */
    a[2] = 0; a[3] = 1;             /* A */
    a[4] = 0; a[5] = 1;             /* IN */
    a[6] = a[7] = a[8] = 0; a[9] = 60;
    a[10] = 0; a[11] = 4;
    a[12] = 10; a[13] = 1; a[14] = 2; a[15] = 3;
    return ql + 16;
}

/* fake upstream: answer one pending query */
static int upstream_answer(int fd, int ms, char *qname_out, size_t cap) {
    struct pollfd pf = { fd, POLLIN, 0 };
    if (poll(&pf, 1, ms) != 1) return -1;
    uint8_t buf[512], ans[512];
    struct sockaddr_storage from;
    socklen_t fl = sizeof from;
    ssize_t r = recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
    if (r < 12) return -1;
    if (qname_out) fl_dns_qname(buf, (size_t)r, qname_out, cap);
    size_t al = make_answer(buf, (size_t)r, ans);
    sendto(fd, ans, al, 0, (struct sockaddr *)&from, fl);
    return 0;
}

/* loopback preflights: some sandboxes block IP UDP (or loopback aliases),
 * in which case the proxy portion skips cleanly instead of failing/hanging */
static int udp_loopback_works(void) {
    int fd = udp_bind("127.0.0.1", 0);
    if (fd < 0) return 0;
    struct sockaddr_in a = { 0 };
    socklen_t l = sizeof a;
    getsockname(fd, (struct sockaddr *)&a, &l);
    int ok = sendto(fd, "x", 1, 0, (struct sockaddr *)&a, sizeof a) == 1;
    struct pollfd pf = { fd, POLLIN, 0 };
    ok = ok && poll(&pf, 1, 500) == 1;
    char b;
    ok = ok && recv(fd, &b, 1, MSG_DONTWAIT) == 1;
    close(fd);
    return ok;
}

static int tcp_listen_port(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0 || listen(fd, 4) < 0) { close(fd); return -1; }
    return fd;
}

static int read_exact(int fd, uint8_t *buf, size_t n) {
    size_t have = 0;
    while (have < n) {
        struct pollfd pf = { fd, POLLIN, 0 };
        if (poll(&pf, 1, 2000) != 1) return -1;
        ssize_t r = recv(fd, buf + have, n - have, 0);
        if (r <= 0) return -1;
        have += (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const uint8_t *buf, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = send(fd, buf + sent, n - sent, MSG_NOSIGNAL);
        if (w <= 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int tcp_loopback_works(void) {
    int lfd = tcp_listen_port(0);
    if (lfd < 0) return 0;
    struct sockaddr_in a = { 0 };
    socklen_t l = sizeof a;
    getsockname(lfd, (struct sockaddr *)&a, &l);
    int cfd = socket(AF_INET, SOCK_STREAM, 0);
    int ok = connect(cfd, (struct sockaddr *)&a, sizeof a) == 0;
    int sfd = ok ? accept(lfd, NULL, NULL) : -1;
    ok = ok && sfd >= 0 && write_all(cfd, (const uint8_t *)"x", 1) == 0;
    char b = 0;
    ok = ok && read_exact(sfd, (uint8_t *)&b, 1) == 0 && b == 'x';
    if (sfd >= 0) close(sfd);
    close(cfd);
    close(lfd);
    return ok;
}

/* fake TCP upstream: accept one connection, answer one query */
static int tcp_upstream_answer(int lfd, char *qname_out, size_t cap) {
    struct pollfd pf = { lfd, POLLIN, 0 };
    if (poll(&pf, 1, 2000) != 1) return -1;
    int fd = accept(lfd, NULL, NULL);
    if (fd < 0) return -1;
    uint8_t hdr[2], buf[512], ans[512];
    int rc = -1;
    if (read_exact(fd, hdr, 2) == 0) {
        size_t ql = ((size_t)hdr[0] << 8) | hdr[1];
        if (ql <= sizeof buf && read_exact(fd, buf, ql) == 0) {
            if (qname_out) fl_dns_qname(buf, ql, qname_out, cap);
            size_t al = make_answer(buf, ql, ans);
            uint8_t ah[2] = { (uint8_t)(al >> 8), (uint8_t)al };
            rc = write_all(fd, ah, 2) == 0 && write_all(fd, ans, al) == 0 ? 0 : -1;
        }
    }
    close(fd);
    return rc;
}

typedef struct learned_rec { int calls; char qname[256]; char ip[64]; } learned_rec;
static void on_learned(void *user, const char *qname, const char *const *ips, int nips) {
    learned_rec *r = user;
    r->calls++;
    fl_strlcpy(r->qname, qname, sizeof r->qname);
    if (nips > 0) fl_strlcpy(r->ip, ips[0], sizeof r->ip);
}

/* ------------------------------------------------------------ suite: dns */

void suite_dns(void) {
    /* qname + matching */
    uint8_t q[300];
    char name[256];
    size_t ql = make_query(0x1234, "Intranet.CORP.example", q);
    CHECK_INT(fl_dns_qname(q, ql, name, sizeof name), 0);
    CHECK_STR(name, "intranet.corp.example");
    CHECK_INT(fl_dns_qname(q, 11, name, sizeof name), -1);
    fl_strlist doms = {0};
    fl_strlist_add(&doms, "corp.example");
    fl_strlist_add(&doms, "*.internal");
    fl_strlist_add(&doms, ".lab.");
    CHECK_INT(fl_dns_domain_match("intranet.corp.example", &doms), 1);
    CHECK_INT(fl_dns_domain_match("corp.example", &doms), 1);
    CHECK_INT(fl_dns_domain_match("notcorp.example", &doms), 0);
    CHECK_INT(fl_dns_domain_match("a.b.internal", &doms), 1);
    CHECK_INT(fl_dns_domain_match("x.lab", &doms), 1);
    CHECK_INT(fl_dns_domain_match("example.org", &doms), 0);
    fl_dns_cfg dc;
    memset(&dc, 0, sizeof dc);
    fl_strlist_add(&dc.vpn_dns, "10.0.0.53");
    fl_strlist_add(&dc.local_dns, "192.168.1.1");
    fl_strlist_add(&dc.split_domains, "corp.example");
    CHECK_STR(fl_dns_pick_upstream(&dc, "wiki.corp.example"), "10.0.0.53");
    CHECK_STR(fl_dns_pick_upstream(&dc, "www.example.org"), "192.168.1.1");
    dc.all_to_vpn = 1;
    CHECK_STR(fl_dns_pick_upstream(&dc, "www.example.org"), "10.0.0.53");
    fl_dns_cfg_free(&dc);
    fl_strlist_free(&doms);

    /* resolv.conf parse / install / restore (plain file and symlink) */
    char dir[] = "/tmp/fl-dns-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char path[300], target[300];
    snprintf(path, sizeof path, "%s/resolv.conf", dir);
    snprintf(target, sizeof target, "%s/stub-resolv.conf", dir);
    const char *orig = "# managed\nnameserver 192.168.1.1\nnameserver 1.1.1.1\nsearch home.lan\n";
    spit(path, orig);
    fl_strlist ns = {0};
    fl_resolv_parse_nameservers(orig, &ns);
    CHECK_INT(ns.n, 2);
    CHECK_STR(ns.v[1], "1.1.1.1");
    fl_strlist_free(&ns);
    fl_strlist listen = {0}, search = {0};
    fl_strlist_add(&listen, "127.0.0.1");
    fl_strlist_add(&search, "corp.example");
    fl_resolv_backup bk;
    char err[256];
    CHECK_INT(fl_resolv_install(&bk, path, &listen, &search, err, sizeof err), 0);
    char *now = slurp(path);
    CHECK(now && strstr(now, "nameserver 127.0.0.1\n"));
    CHECK(now && strstr(now, "search corp.example localdomain\n"));
    CHECK(now && !strstr(now, "192.168.1.1"));
    free(now);
    CHECK_INT(fl_resolv_restore(&bk), 0);
    now = slurp(path);
    CHECK_STR(now, orig);
    free(now);
    CHECK_INT(fl_resolv_restore(&bk), 0);   /* idempotent */
    unlink(path);
    spit(target, "nameserver 127.0.0.53\n");
    CHECK_INT(symlink(target, path), 0);
    CHECK_INT(fl_resolv_install(&bk, path, &listen, &search, err, sizeof err), 0);
    struct stat lst;
    CHECK(lstat(path, &lst) == 0 && S_ISREG(lst.st_mode));
    CHECK_INT(fl_resolv_restore(&bk), 0);
    CHECK(lstat(path, &lst) == 0 && S_ISLNK(lst.st_mode));
    now = slurp(target);
    CHECK_STR(now, "nameserver 127.0.0.53\n");   /* the link target is untouched */
    free(now);
    unlink(path); unlink(target); rmdir(dir);

    /* A-record parsing for dynamic-domain route learning */
    {
        uint8_t ans[512];
        size_t al = make_answer(q, make_query(0x1234, "wiki.corp.example", q), ans);
        char ips[4][64];
        CHECK_INT(fl_dns_answer_a_records(ans, al, ips, 4), 1);
        CHECK_STR(ips[0], "10.1.2.3");
        CHECK_INT(fl_dns_answer_a_records(ans, 10, ips, 4), -1);
    }

    /* proxy: split domains to the VPN server, the rest to the original one.
     * Everything on 127.0.0.1 with distinct ports (no loopback aliases);
     * portions whose transport does not work on this host skip cleanly. */
    int udp_ok = udp_loopback_works();
    int tcp_ok = tcp_loopback_works();
    if (!udp_ok) fprintf(stderr, "dns: UDP loopback unavailable, skipping UDP proxy checks\n");
    if (!tcp_ok) fprintf(stderr, "dns: TCP loopback unavailable, skipping TCP proxy checks\n");
    if (!udp_ok && !tcp_ok) {
        fl_strlist_free(&listen);
        fl_strlist_free(&search);
        return;
    }
    int vpn_port = free_udp_port("127.0.0.1");
    int vpn_fd = udp_bind("127.0.0.1", vpn_port);
    int loc_port = free_udp_port("127.0.0.1");
    int loc_fd = udp_bind("127.0.0.1", loc_port);
    int px_port = free_udp_port("127.0.0.1");
    int vpn_tcp = tcp_ok ? tcp_listen_port(vpn_port) : -1;
    int loc_tcp = tcp_ok ? tcp_listen_port(loc_port) : -1;
    CHECK(vpn_fd >= 0 && loc_fd >= 0);
    learned_rec learned = {0};
    memset(&dc, 0, sizeof dc);
    dc.listen_ip = "127.0.0.1";
    dc.port = px_port;
    dc.upstream_port_vpn = vpn_port;
    dc.upstream_port_local = loc_port;
    dc.on_learned = on_learned;
    dc.on_learned_user = &learned;
    fl_strlist_add(&dc.vpn_dns, "127.0.0.1");
    fl_strlist_add(&dc.local_dns, "127.0.0.1");
    fl_strlist_add(&dc.split_domains, "corp.example");
    fl_dns_proxy px;
    CHECK_INT(fl_dns_proxy_start(&px, &dc, err, sizeof err), 0);
    fl_dns_cfg_free(&dc);
    if (tcp_ok) CHECK(px.tfd >= 0);
    const struct { const char *name; int vpn; uint16_t id; } cases[] = {
        { "wiki.corp.example", 1, 0xBEEF }, { "www.example.org", 0, 0x0102 } };
    if (udp_ok) {
        int cfd = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in pa = { 0 };
        pa.sin_family = AF_INET;
        pa.sin_port = htons((uint16_t)px_port);
        inet_pton(AF_INET, "127.0.0.1", &pa.sin_addr);
        for (int i = 0; i < 2; i++) {
            ql = make_query(cases[i].id, cases[i].name, q);
            sendto(cfd, q, ql, 0, (struct sockaddr *)&pa, sizeof pa);
            char seen[256] = "";
            CHECK_INT(upstream_answer(cases[i].vpn ? vpn_fd : loc_fd, 2000, seen, sizeof seen), 0);
            CHECK_STR(seen, cases[i].name);
            uint8_t ans[512] = {0};
            struct pollfd pf = { cfd, POLLIN, 0 };
            CHECK(poll(&pf, 1, 2000) == 1);
            /* non-blocking: a failed poll above must fail the test, not hang it */
            ssize_t r = recv(cfd, ans, sizeof ans, MSG_DONTWAIT);
            CHECK_INT(r, (long)ql + 16);
            CHECK_INT((ans[0] << 8 | ans[1]), cases[i].id);   /* original transaction id restored */
            CHECK(ans[2] & 0x80);
        }
        close(cfd);
    }
    if (tcp_ok) {
        int cfd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in pa = { 0 };
        pa.sin_family = AF_INET;
        pa.sin_port = htons((uint16_t)px_port);
        inet_pton(AF_INET, "127.0.0.1", &pa.sin_addr);
        CHECK_INT(connect(cfd, (struct sockaddr *)&pa, sizeof pa), 0);
        for (int i = 0; i < 2; i++) {   /* two sequential queries, one connection */
            ql = make_query(cases[i].id, cases[i].name, q);
            uint8_t hdr[2] = { (uint8_t)(ql >> 8), (uint8_t)ql };
            CHECK_INT(write_all(cfd, hdr, 2), 0);
            CHECK_INT(write_all(cfd, q, ql), 0);
            char seen[256] = "";
            CHECK_INT(tcp_upstream_answer(cases[i].vpn ? vpn_tcp : loc_tcp, seen, sizeof seen), 0);
            CHECK_STR(seen, cases[i].name);
            uint8_t ah[2], ans[512] = {0};
            CHECK_INT(read_exact(cfd, ah, 2), 0);
            size_t al = ((size_t)ah[0] << 8) | ah[1];
            CHECK_INT(al, ql + 16);
            CHECK_INT(read_exact(cfd, ans, al), 0);
            CHECK_INT((ans[0] << 8 | ans[1]), cases[i].id);
            CHECK(ans[2] & 0x80);
        }
        close(cfd);
    }
    int per = (udp_ok ? 1 : 0) + (tcp_ok ? 1 : 0);
    CHECK_INT(px.to_vpn, per);
    CHECK_INT(px.to_local, per);
    CHECK_INT(px.tcp_queries, tcp_ok ? 2 : 0);
    /* dynamic-domain learning fired for the split domain only */
    CHECK_INT(learned.calls, per);
    CHECK_STR(learned.qname, "wiki.corp.example");
    CHECK_STR(learned.ip, "10.1.2.3");
    fl_dns_proxy_stop(&px);
    close(vpn_fd); close(loc_fd);
    if (vpn_tcp >= 0) close(vpn_tcp);
    if (loc_tcp >= 0) close(loc_tcp);
    fl_strlist_free(&listen);
    fl_strlist_free(&search);
}

/* ------------------------------------------------------------ suite: vpn (end to end) */

typedef struct ctr_rng { unsigned calls; } ctr_rng;

/* call k returns SHA-256("vpn-test" || k) truncated */
static void ctr_rand(void *u, uint8_t *out, size_t n) {
    ctr_rng *r = u;
    char lbl[32];
    snprintf(lbl, sizeof lbl, "vpn-test-%u", r->calls++);
    uint8_t h[32];
    fl_sha256(lbl, strlen(lbl), h);
    for (size_t i = 0; i < n; i++) out[i] = h[i % 32];
}

typedef struct gw_thread {
    pthread_t th;
    volatile int stop;
    fl_wg_peer peer;
    fl_wg_transport *tr;
    int handshakes, echoed;
} gw_thread;

static void *gw_run(void *arg) {
    gw_thread *g = arg;
    static uint8_t buf[70000], out[70000], enc[70000];
    while (!g->stop) {
        struct pollfd pf = { g->tr->pollfd(g->tr), POLLIN, 0 };
        poll(&pf, 1, 20);
        long n;
        while ((n = g->tr->recv(g->tr, buf, sizeof buf)) > 0) {
            long long now = fl_mono_ms();
            int ty = fl_wg_msg_type(buf, (size_t)n);
            if (ty == FL_WG_MSG_INITIATION) {
                uint8_t r[FL_WG_RESPONSE_LEN];
                if (!fl_wg_consume_initiation(&g->peer, now, buf, (size_t)n) && !fl_wg_create_response(&g->peer, now, r)) {
                    g->tr->send(g->tr, r, sizeof r);
                    g->handshakes++;
                }
            } else if (ty == FL_WG_MSG_DATA) {
                long d = fl_wg_decrypt(&g->peer, now, buf, (size_t)n, out, sizeof out);
                size_t ip = d > 0 ? fl_wg_ip_len(out, (size_t)d) : 0;
                if (ip) {
                    long e = fl_wg_encrypt(&g->peer, now, out, ip, enc, sizeof enc);
                    if (e > 0 && !g->tr->send(g->tr, enc, (size_t)e)) g->echoed++;
                }
            }
        }
    }
    return NULL;
}

typedef struct tr_hook { int fd; int used; } tr_hook;

static fl_wg_transport *make_tr(void *u, int tcp, const char *host, int port) {
    tr_hook *h = u;
    if (tcp || h->used) return NULL;
    h->used = 1;
    return fl_wg_fd_transport(h->fd, 0);
}

static long long fixed_clock2(void *u) { (void)u; return 1700000000LL; }

static int count_reports(mock_http *m, const char *type) {
    char needle[32];
    snprintf(needle, sizeof needle, "\"type\":\"%s\"", type);
    int n = 0;
    for (int i = 0; i < m->nreqs; i++)
        if (strstr(m->reqs[i].url, "/vpn/report") && m->reqs[i].body && strstr(m->reqs[i].body, needle)) n++;
    return n;
}

void suite_vpn(void) {
    fl_config cfg;
    fl_client c;
    mock_http m;
    fl_config_init(&cfg);
    fl_set_str(&cfg.device_id, "0123456789abcdef0123456789abcdef");
    fl_set_str(&cfg.company.code, "acme");
    fl_set_str(&cfg.company.domain, "https://vpn.acme.test");
    fl_jar_put(&cfg.jar, "vpn-token", "jwtABC", "vpn.acme.test", "/", 1, 0);
    mock_init(&m);
    fl_client_init(&c, &cfg, mock_transport(&m));
    c.clock = fixed_clock2;

    /* the gateway's static key; the client's keys come from ctr_rand:
     * call 0 = first keypair (rejected with 1010), call 1 = second keypair */
    uint8_t gpriv[32], gpub[32], cpriv[32], cpub[32];
    fl_x25519_keygen(gpriv, gpub);
    ctr_rng probe = { 1 };
    ctr_rand(&probe, cpriv, 32);
    cpriv[0] &= 248; cpriv[31] = (uint8_t)((cpriv[31] & 127) | 64);
    fl_x25519_public(cpriv, cpub);
    char *gpub_b64 = fl_base64_encode(gpub, 32);
    char body[2048];
    snprintf(body, sizeof body,
             "{\"code\":0,\"data\":{\"ip\":\"10.200.0.5\",\"ip_mask\":\"24\",\"public_key\":\"%s\",\"protocol_version\":\"v2\","
             "\"setting\":{\"vpn_mtu\":1380,\"vpn_dns\":\"10.0.0.53\",\"vpn_dns_domain_split\":[\"corp.example\"],"
             "\"vpn_route_split\":[\"10.0.0.0/8\"],\"search_domain\":[\"corp.example\"]}}}", gpub_b64);
    mock_add(&m, "/vpn/ping", 200, "{\"code\":0}", NULL);
    mock_add(&m, "/vpn/conn", 200, "{\"code\":1010,\"message\":\"PublicKey duplicate\"}", NULL);
    mock_add(&m, "/vpn/conn", 200, body, NULL);
    for (int i = 0; i < 20; i++) mock_add(&m, "/vpn/report", 200, "{\"code\":0}", NULL);

    gw_thread g;
    memset(&g, 0, sizeof g);
    fl_wg_peer_init(&g.peer, gpriv, cpub, NULL, FL_WG_ID_CORPLINK);
    int tun[2], wire[2];
    socketpair(AF_UNIX, SOCK_DGRAM, 0, tun);
    socketpair(AF_UNIX, SOCK_DGRAM, 0, wire);
    g.tr = fl_wg_fd_transport(wire[1], 0);
    pthread_create(&g.th, NULL, gw_run, &g);

    char dir[] = "/tmp/fl-vpn-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char rpath[300];
    snprintf(rpath, sizeof rpath, "%s/resolv.conf", dir);
    const char *orig = "nameserver 192.168.1.1\n";
    spit(rpath, orig);

    struct { pthread_mutex_t mu; char *lines[256]; int n; } rec;
    memset(&rec, 0, sizeof rec);
    pthread_mutex_init(&rec.mu, NULL);
    extern int vpn_rec_run(void *u, const char *const *argv);

    fl_gateway gw = { "192.168.1.1", "eth0" };
    tr_hook hook = { wire[0], 0 };
    ctr_rng rng = { 0 };
    fl_vpn_opts o;
    fl_vpn_opts_init(&o);
    o.full = 0;
    o.tun_fd = tun[0];
    o.runner.run = vpn_rec_run;
    o.runner.user = &rec;
    o.gateway = &gw;
    o.resolv_path = rpath;
    o.dns_listen = "127.0.0.1";
    o.dns_port = free_udp_port("127.0.0.1");
    o.skip_priv_check = 1;
    o.make_transport = make_tr;
    o.transport_user = &hook;
    o.report_interval_ms = 300;
    o.wg_rand = ctr_rand;
    o.wg_rand_user = &rng;

    fl_vpn *v = calloc(1, sizeof *v);
    fl_vpn_init(v, &c);
    int rc = fl_vpn_connect(v, &(fl_vpn_node){ .id = 7, .display_name = (char *)"Shanghai", .ip = (char *)"203.0.113.9",
                                               .api_port = 8443, .vpn_port = 51820, .protocol_mode = 0 }, &o);
    fl_vpn_status st;
    fl_vpn_status_get(v, &st);
    if (rc) fprintf(stderr, "connect failed: %s\n", st.error);
    CHECK_INT(rc, 0);
    CHECK_INT(st.state, FL_VPN_CONNECTED);
    CHECK_STR(st.ip, "10.200.0.5");
    CHECK_INT(st.prefix, 24);
    CHECK_INT(st.mtu, 1380);
    CHECK_STR(st.proto, "UDP");
    CHECK_STR(st.identifier, FL_WG_ID_CORPLINK);
    CHECK_STR(st.node, "Shanghai");
    CHECK_INT(st.wg.handshake_ok, 1);
    CHECK_INT(g.handshakes, 1);

    fl_vpn_lock_client(v);
    /* 1010 -> a new keypair was generated and sent */
    int nconn = 0;
    const char *k1 = NULL, *k2 = NULL;
    for (int i = 0; i < m.nreqs; i++) if (strstr(m.reqs[i].url, "/vpn/conn")) {
        nconn++;
        if (nconn == 1) k1 = strstr(m.reqs[i].body, "public_key"); else k2 = strstr(m.reqs[i].body, "public_key");
    }
    CHECK_INT(nconn, 2);
    CHECK(k1 && k2 && strncmp(k1, k2, 50) != 0);
    CHECK(strstr(m.reqs[0].url, "/vpn/ping") != NULL);
    fl_vpn_unlock_client(v);

    pthread_mutex_lock(&rec.mu);
    int has_addr = 0, has_route = 0, has_ep = 0, has_dns_route = 0;
    for (int i = 0; i < rec.n; i++) {
        has_addr |= !strcmp(rec.lines[i], "ip addr add 10.200.0.5/24 dev utun");
        has_route |= !strcmp(rec.lines[i], "ip route add 10.0.0.0/8 dev utun");
        has_ep |= !strcmp(rec.lines[i], "ip route add 203.0.113.9/32 via 192.168.1.1 dev eth0");
        has_dns_route |= !strcmp(rec.lines[i], "ip route add 10.0.0.53/32 dev utun");
    }
    pthread_mutex_unlock(&rec.mu);
    CHECK(has_addr && has_route && has_ep && has_dns_route);
    char *rc_now = slurp(rpath);
    CHECK(rc_now && strstr(rc_now, "nameserver 127.0.0.1\nsearch corp.example localdomain\n"));
    free(rc_now);

    /* traffic through the tunnel: TUN -> gateway (echo) -> TUN */
    const uint8_t pkt[20] = { 0x45, 0, 0, 20, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 10, 200, 0, 5, 10, 0, 0, 1 };
    CHECK_INT((int)write(tun[1], pkt, sizeof pkt), 20);
    struct pollfd pf = { tun[1], POLLIN, 0 };
    CHECK(poll(&pf, 1, 2000) == 1);
    uint8_t back[64];
    CHECK_INT((int)read(tun[1], back, sizeof back), 20);
    CHECK(!memcmp(back, pkt, 20));

    /* periodic /vpn/report type 100 */
    struct timespec ts = { 0, 800 * 1000000L };
    nanosleep(&ts, NULL);
    fl_vpn_status_get(v, &st);
    CHECK(st.reports_ok >= 1);
    CHECK_INT(st.wg.tx_bytes, 20);
    CHECK_INT(st.wg.rx_bytes, 20);
    fl_vpn_lock_client(v);
    CHECK(count_reports(&m, "100") >= 1);
    fl_vpn_unlock_client(v);

    /* disconnect: report 101, routes removed, resolv.conf restored */
    fl_vpn_disconnect(v);
    fl_vpn_status_get(v, &st);
    CHECK_INT(st.state, FL_VPN_DISCONNECTED);
    CHECK_INT(count_reports(&m, "101"), 1);
    const mock_req *last = mock_last(&m);
    CHECK(last && strstr(last->body, "\"type\":\"101\"") && strstr(last->body, "\"ip\":\"10.200.0.5\""));
    rc_now = slurp(rpath);
    CHECK_STR(rc_now, orig);
    free(rc_now);
    pthread_mutex_lock(&rec.mu);
    int has_del = 0, has_addr_del = 0;
    for (int i = 0; i < rec.n; i++) {
        has_del |= !strcmp(rec.lines[i], "ip route del 10.0.0.0/8 dev utun");
        has_addr_del |= !strcmp(rec.lines[i], "ip addr del 10.200.0.5/24 dev utun");
    }
    pthread_mutex_unlock(&rec.mu);
    CHECK(has_del && has_addr_del);
    /* no report after disconnect */
    int reports = count_reports(&m, "100");
    nanosleep(&ts, NULL);
    CHECK_INT(count_reports(&m, "100"), reports);

    /* 3002: the gateway wants an OTP; nothing on the host is touched */
    int lines_before = rec.n;
    mock_add(&m, "/vpn/ping", 200, "{\"code\":0}", NULL);
    mock_add(&m, "/vpn/conn", 200, "{\"code\":3002,\"message\":\"need otp\"}", NULL);
    hook.used = 0;
    CHECK_INT(fl_vpn_connect(v, &(fl_vpn_node){ .ip = (char *)"203.0.113.9", .api_port = 8443, .vpn_port = 51820 }, &o), -1);
    fl_vpn_status_get(v, &st);
    CHECK_INT(st.state, FL_VPN_ERROR);
    CHECK_INT(st.last_code, 3002);
    CHECK(strstr(st.error, "OTP") != NULL);
    CHECK_INT(rec.n, lines_before);

    /* without privileges a real connect stops before any request */
    if (geteuid() != 0) {
        fl_vpn_opts o2;
        fl_vpn_opts_init(&o2);
        int nreq = m.nreqs;
        CHECK_INT(fl_vpn_connect(v, &(fl_vpn_node){ .ip = (char *)"203.0.113.9", .api_port = 8443, .vpn_port = 51820 }, &o2), -1);
        fl_vpn_status_get(v, &st);
        CHECK(strstr(st.error, "CAP_NET_ADMIN") != NULL || strstr(st.error, "root") != NULL);
        CHECK_INT(m.nreqs, nreq);
    }

    fl_vpn_free(v);
    free(v);
    g.stop = 1;
    pthread_join(g.th, NULL);
    fl_wg_transport_destroy(g.tr);
    close(tun[0]); close(tun[1]);
    unlink(rpath); rmdir(dir);
    for (int i = 0; i < rec.n; i++) free(rec.lines[i]);
    pthread_mutex_destroy(&rec.mu);
    free(gpub_b64);
    fl_client_free(&c);
    fl_config_free(&cfg);
    mock_free(&m);
}

int vpn_rec_run(void *u, const char *const *argv) {
    struct { pthread_mutex_t mu; char *lines[256]; int n; } *r = u;
    fl_buf b = {0};
    for (int i = 0; argv[i]; i++) fl_buf_printf(&b, "%s%s", i ? " " : "", argv[i]);
    pthread_mutex_lock(&r->mu);
    if (r->n < 256) r->lines[r->n++] = fl_buf_steal(&b); else fl_buf_free(&b);
    pthread_mutex_unlock(&r->mu);
    return 0;
}
