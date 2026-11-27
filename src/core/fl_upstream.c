/* fl_upstream.c - see fl_upstream.h */
#include "fl_upstream.h"
#include "fl_util.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int hexv(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* percent-decode [p, p+n) into out; -1 on overflow / bad escape */
static int pct_decode(const char *p, size_t n, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        int ch = (unsigned char)p[i];
        if (ch == '%') {
            if (i + 2 >= n) return -1;
            int a = hexv(p[i + 1]), b = hexv(p[i + 2]);
            if (a < 0 || b < 0) return -1;
            ch = a * 16 + b;
            i += 2;
        }
        if (o + 1 >= cap) return -1;
        out[o++] = (char)ch;
    }
    out[o] = 0;
    return 0;
}

void fl_upstream_wipe(fl_upstream *u) { if (u) fl_secure_zero(u, sizeof *u); }

int fl_upstream_parse(const char *url, fl_upstream *u, char *err, size_t errcap) {
    memset(u, 0, sizeof *u);
    if (!url) return 0;
    while (*url == ' ' || *url == '\t') url++;
    if (!*url) return 0;
    const char *sep = strstr(url, "://");
    if (!sep) { snprintf(err, errcap, "upstream_proxy: missing scheme (socks5:// or http://)"); return -1; }
    size_t sl = (size_t)(sep - url);
    char scheme[16];
    if (sl >= sizeof scheme) { snprintf(err, errcap, "upstream_proxy: bad scheme"); return -1; }
    memcpy(scheme, url, sl);
    scheme[sl] = 0;
    if (!fl_strcasecmp(scheme, "socks5") || !fl_strcasecmp(scheme, "socks5h") || !fl_strcasecmp(scheme, "socks"))
        u->scheme = FL_UP_SOCKS5;
    else if (!fl_strcasecmp(scheme, "http"))
        u->scheme = FL_UP_HTTP;
    else {
        snprintf(err, errcap, "upstream_proxy: unsupported scheme \"%s\" (use socks5 or http)", scheme);
        return -1;
    }
    const char *rest = sep + 3;
    size_t rl = strcspn(rest, "/?#");
    const char *at = NULL;
    for (size_t i = 0; i < rl; i++) if (rest[i] == '@') at = rest + i;   /* last '@' */
    const char *hp = rest;
    if (at) {
        const char *colon = memchr(rest, ':', (size_t)(at - rest));
        size_t ulen = colon ? (size_t)(colon - rest) : (size_t)(at - rest);
        if (pct_decode(rest, ulen, u->user, sizeof u->user) ||
            (colon && pct_decode(colon + 1, (size_t)(at - colon - 1), u->pass, sizeof u->pass))) {
            fl_upstream_wipe(u);
            snprintf(err, errcap, "upstream_proxy: bad credentials");
            return -1;
        }
        hp = at + 1;
    }
    size_t hl = (size_t)(rest + rl - hp);
    const char *port_s = NULL;
    size_t hostlen;
    if (hl && hp[0] == '[') {
        const char *rb = memchr(hp, ']', hl);
        if (!rb) { fl_upstream_wipe(u); snprintf(err, errcap, "upstream_proxy: bad IPv6 host"); return -1; }
        hostlen = (size_t)(rb - hp - 1);
        if (hostlen >= sizeof u->host) hostlen = sizeof u->host - 1;
        memcpy(u->host, hp + 1, hostlen);
        u->host[hostlen] = 0;
        if (rb + 1 < hp + hl && rb[1] == ':') port_s = rb + 2;
    } else {
        const char *colon = NULL;
        for (size_t i = 0; i < hl; i++) if (hp[i] == ':') colon = hp + i;
        hostlen = colon ? (size_t)(colon - hp) : hl;
        if (hostlen >= sizeof u->host) hostlen = sizeof u->host - 1;
        memcpy(u->host, hp, hostlen);
        u->host[hostlen] = 0;
        if (colon) port_s = colon + 1;
    }
    if (!u->host[0]) { fl_upstream_wipe(u); snprintf(err, errcap, "upstream_proxy: missing host"); return -1; }
    if (port_s) {
        char *end = NULL;
        long p = strtol(port_s, &end, 10);
        if (end == port_s || p <= 0 || p > 65535 || (end < rest + rl && *end != '/')) {
            fl_upstream_wipe(u);
            snprintf(err, errcap, "upstream_proxy: bad port");
            return -1;
        }
        u->port = (int)p;
    } else {
        u->port = u->scheme == FL_UP_SOCKS5 ? 1080 : 8080;
    }
    return 0;
}

int fl_upstream_curl_url(const fl_upstream *u, char *out, size_t cap) {
    if (!u || u->scheme == FL_UP_NONE) { if (cap) out[0] = 0; return -1; }
    const char *sc = u->scheme == FL_UP_SOCKS5 ? "socks5h" : "http";
    if (strchr(u->host, ':')) snprintf(out, cap, "%s://[%s]:%d", sc, u->host, u->port);
    else snprintf(out, cap, "%s://%s:%d", sc, u->host, u->port);
    return 0;
}

void fl_upstream_describe(const fl_upstream *u, char *out, size_t cap) {
    if (!u || u->scheme == FL_UP_NONE) { snprintf(out, cap, "direct"); return; }
    snprintf(out, cap, "%s %s:%d%s", u->scheme == FL_UP_SOCKS5 ? "socks5" : "http", u->host, u->port,
             u->user[0] ? " (auth)" : "");
}

/* ------------------------------------------------------------ socket helpers */

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int wait_fd(int fd, short ev, long long deadline) {
    for (;;) {
        long long left = deadline - now_ms();
        if (left <= 0) { errno = ETIMEDOUT; return -1; }
        struct pollfd pf = { fd, ev, 0 };
        int r = poll(&pf, 1, (int)left);
        if (r > 0) return 0;
        if (r == 0) { errno = ETIMEDOUT; return -1; }
        if (errno != EINTR) return -1;
    }
}

static int send_all(int fd, const void *p, size_t n, long long deadline) {
    const unsigned char *b = p;
    while (n) {
        if (wait_fd(fd, POLLOUT, deadline)) return -1;
        ssize_t w = send(fd, b, n, MSG_NOSIGNAL);
        if (w < 0) { if (errno == EINTR || errno == EAGAIN) continue; return -1; }
        b += w;
        n -= (size_t)w;
    }
    return 0;
}

static int recv_exact(int fd, void *p, size_t n, long long deadline) {
    unsigned char *b = p;
    while (n) {
        if (wait_fd(fd, POLLIN, deadline)) return -1;
        ssize_t r = recv(fd, b, n, 0);
        if (r == 0) { errno = ECONNRESET; return -1; }
        if (r < 0) { if (errno == EINTR || errno == EAGAIN) continue; return -1; }
        b += r;
        n -= (size_t)r;
    }
    return 0;
}

static void set_block(int fd, int nonblock) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return;
    fcntl(fd, F_SETFL, nonblock ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK));
}

int fl_tcp_connect_timeout(const char *host, int port, int timeout_ms, char *err, size_t errcap) {
    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char ps[16];
    snprintf(ps, sizeof ps, "%d", port);
    int rc = getaddrinfo(host, ps, &hints, &ai);
    if (rc || !ai) { snprintf(err, errcap, "resolve %s: %s", host, gai_strerror(rc)); return -1; }
    long long deadline = now_ms() + (timeout_ms > 0 ? timeout_ms : 10000);
    int fd = -1;
    int last = ETIMEDOUT;
    for (struct addrinfo *a = ai; a; a = a->ai_next) {
        fd = socket(a->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) { last = errno; continue; }
        set_block(fd, 1);
        if (connect(fd, a->ai_addr, a->ai_addrlen) == 0) break;
        if (errno == EINPROGRESS && wait_fd(fd, POLLOUT, deadline) == 0) {
            int soerr = 0;
            socklen_t sl = sizeof soerr;
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 && soerr == 0) break;
            last = soerr ? soerr : errno;
        } else {
            last = errno;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(ai);
    if (fd < 0) { snprintf(err, errcap, "connect %s:%d: %s", host, port, strerror(last)); return -1; }
    set_block(fd, 0);
    return fd;
}

/* ------------------------------------------------------------ SOCKS5 (RFC 1928 / 1929) */

static const char *socks_rep(int r) {
    static const char *M[] = { "succeeded", "general failure", "not allowed by ruleset", "network unreachable",
                               "host unreachable", "connection refused", "TTL expired", "command not supported",
                               "address type not supported" };
    return (r >= 0 && r < 9) ? M[r] : "unknown error";
}

int fl_socks5_connect(int fd, const char *user, const char *pass, const char *host, int port, int timeout_ms,
                      char *err, size_t errcap) {
    long long deadline = now_ms() + (timeout_ms > 0 ? timeout_ms : 10000);
    int auth = user && *user;
    unsigned char g[4] = { 5, (unsigned char)(auth ? 2 : 1), 0, 2 };
    if (send_all(fd, g, auth ? 4 : 3, deadline)) goto io;
    unsigned char sel[2];
    if (recv_exact(fd, sel, 2, deadline)) goto io;
    if (sel[0] != 5) { snprintf(err, errcap, "upstream is not a SOCKS5 proxy"); return -1; }
    if (sel[1] == 2) {
        if (!auth) { snprintf(err, errcap, "SOCKS5 proxy wants a username/password"); return -1; }
        size_t ul = strlen(user), pl = pass ? strlen(pass) : 0;
        if (ul > 255 || pl > 255) { snprintf(err, errcap, "SOCKS5 credentials too long"); return -1; }
        unsigned char a[515];
        size_t n = 0;
        a[n++] = 1;
        a[n++] = (unsigned char)ul;
        memcpy(a + n, user, ul); n += ul;
        a[n++] = (unsigned char)pl;
        if (pl) memcpy(a + n, pass, pl);
        n += pl;
        int rc = send_all(fd, a, n, deadline);
        fl_secure_zero(a, sizeof a);
        if (rc) goto io;
        unsigned char ar[2];
        if (recv_exact(fd, ar, 2, deadline)) goto io;
        if (ar[1] != 0) { snprintf(err, errcap, "SOCKS5 authentication failed"); return -1; }
    } else if (sel[1] != 0) {
        snprintf(err, errcap, "SOCKS5 proxy accepts none of our auth methods");
        return -1;
    }
    unsigned char rq[262];
    size_t n = 0;
    rq[n++] = 5; rq[n++] = 1; rq[n++] = 0;
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1) {
        rq[n++] = 1; memcpy(rq + n, &a4, 4); n += 4;
    } else if (inet_pton(AF_INET6, host, &a6) == 1) {
        rq[n++] = 4; memcpy(rq + n, &a6, 16); n += 16;
    } else {
        size_t hl = strlen(host);
        if (hl == 0 || hl > 255) { snprintf(err, errcap, "SOCKS5: bad host name"); return -1; }
        rq[n++] = 3; rq[n++] = (unsigned char)hl; memcpy(rq + n, host, hl); n += hl;
    }
    rq[n++] = (unsigned char)(port >> 8);
    rq[n++] = (unsigned char)port;
    if (send_all(fd, rq, n, deadline)) goto io;
    unsigned char rp[4];
    if (recv_exact(fd, rp, 4, deadline)) goto io;
    if (rp[0] != 5) { snprintf(err, errcap, "SOCKS5: bad reply"); return -1; }
    if (rp[1] != 0) { snprintf(err, errcap, "SOCKS5 CONNECT %s:%d: %s", host, port, socks_rep(rp[1])); return -1; }
    size_t skip;
    if (rp[3] == 1) skip = 4 + 2;
    else if (rp[3] == 4) skip = 16 + 2;
    else if (rp[3] == 3) {
        unsigned char l;
        if (recv_exact(fd, &l, 1, deadline)) goto io;
        skip = (size_t)l + 2;
    } else { snprintf(err, errcap, "SOCKS5: bad bound address type"); return -1; }
    unsigned char junk[260];
    if (recv_exact(fd, junk, skip, deadline)) goto io;
    return 0;
io:
    snprintf(err, errcap, "SOCKS5 proxy: %s", strerror(errno));
    return -1;
}

/* ------------------------------------------------------------ HTTP CONNECT */

int fl_http_connect(int fd, const char *user, const char *pass, const char *host, int port, int timeout_ms,
                    char *err, size_t errcap) {
    long long deadline = now_ms() + (timeout_ms > 0 ? timeout_ms : 10000);
    fl_buf b = {0};
    int v6 = strchr(host, ':') != NULL;
    fl_buf_printf(&b, "CONNECT %s%s%s:%d HTTP/1.1\r\nHost: %s%s%s:%d\r\n", v6 ? "[" : "", host, v6 ? "]" : "", port,
                  v6 ? "[" : "", host, v6 ? "]" : "", port);
    if (user && *user) {
        fl_buf cred = {0};
        fl_buf_printf(&cred, "%s:%s", user, pass ? pass : "");
        char *enc = fl_base64_encode((const uint8_t *)cred.data, cred.len);
        fl_buf_printf(&b, "Proxy-Authorization: Basic %s\r\n", enc ? enc : "");
        if (enc) { fl_secure_zero(enc, strlen(enc)); free(enc); }
        fl_secure_zero(cred.data, cred.len);
        fl_buf_free(&cred);
    }
    fl_buf_puts(&b, "Proxy-Connection: keep-alive\r\n\r\n");
    int rc = send_all(fd, b.data, b.len, deadline);
    fl_secure_zero(b.data, b.len);
    fl_buf_free(&b);
    if (rc) { snprintf(err, errcap, "HTTP proxy: %s", strerror(errno)); return -1; }
    /* read the response head byte by byte: nothing after it may be consumed */
    char head[4096];
    size_t n = 0;
    while (n < sizeof head - 1) {
        if (recv_exact(fd, head + n, 1, deadline)) { snprintf(err, errcap, "HTTP proxy: %s", strerror(errno)); return -1; }
        n++;
        if (n >= 4 && !memcmp(head + n - 4, "\r\n\r\n", 4)) break;
    }
    head[n] = 0;
    int code = 0;
    if (sscanf(head, "HTTP/%*d.%*d %d", &code) != 1) { snprintf(err, errcap, "HTTP proxy: bad response"); return -1; }
    if (code < 200 || code > 299) {
        char *eol = strstr(head, "\r\n");
        if (eol) *eol = 0;
        snprintf(err, errcap, "HTTP proxy refused CONNECT: %.120s", head);
        return -1;
    }
    return 0;
}

int fl_upstream_dial(const fl_upstream *u, const char *host, int port, int timeout_ms, char *err, size_t errcap) {
    if (!u || u->scheme == FL_UP_NONE) return fl_tcp_connect_timeout(host, port, timeout_ms, err, errcap);
    long long start = now_ms();
    int fd = fl_tcp_connect_timeout(u->host, u->port, timeout_ms, err, errcap);
    if (fd < 0) {
        char e2[200];
        fl_strlcpy(e2, err, sizeof e2);
        snprintf(err, errcap, "upstream proxy unreachable: %s", e2);
        return -1;
    }
    int left = timeout_ms - (int)(now_ms() - start);
    if (left < 1000) left = 1000;
    int rc = u->scheme == FL_UP_SOCKS5 ? fl_socks5_connect(fd, u->user, u->pass, host, port, left, err, errcap)
                                       : fl_http_connect(fd, u->user, u->pass, host, port, left, err, errcap);
    if (rc) { close(fd); return -1; }
    return fd;
}
