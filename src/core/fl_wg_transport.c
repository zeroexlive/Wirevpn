/* fl_wg_transport.c - see fl_wg_transport.h */
#include "fl_wg_transport.h"
#include "fl_upstream.h"
#include "fl_util.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------ framing */

long fl_wg_frame_encode(const uint8_t *payload, size_t n, uint8_t *out, size_t cap) {
    if (n == 0 || n > FL_WG_FRAME_MAX || cap < n + 4) return -1;
    out[0] = (uint8_t)n; out[1] = (uint8_t)(n >> 8); out[2] = (uint8_t)(n >> 16); out[3] = (uint8_t)(n >> 24);
    memcpy(out + 4, payload, n);
    return (long)(n + 4);
}

void fl_wg_framer_reset(fl_wg_framer *f) { f->len = 0; f->broken = 0; }

int fl_wg_framer_push(fl_wg_framer *f, const uint8_t *p, size_t n) {
    if (f->broken) return -1;
    if (n > sizeof f->buf - f->len) { f->broken = 1; return -1; }
    memcpy(f->buf + f->len, p, n);
    f->len += n;
    return 0;
}

long fl_wg_framer_pop(fl_wg_framer *f, uint8_t *out, size_t cap) {
    if (f->broken) return -1;
    if (f->len < 4) return 0;
    uint32_t n = (uint32_t)f->buf[0] | (uint32_t)f->buf[1] << 8 | (uint32_t)f->buf[2] << 16 |
                 (uint32_t)f->buf[3] << 24;
    if (n == 0 || n > FL_WG_FRAME_MAX || n > cap) { f->broken = 1; return -1; }
    if (f->len < 4 + (size_t)n) return 0;
    memcpy(out, f->buf + 4, n);
    memmove(f->buf, f->buf + 4 + n, f->len - 4 - n);
    f->len -= 4 + n;
    return (long)n;
}

/* ------------------------------------------------------------ common */

typedef struct sock_tr {
    fl_wg_transport base;
    int fd;
    int framed;
    int lazy;                 /* TCP: dial on demand */
    struct sockaddr_storage addr;
    socklen_t addrlen;
    long long last_rx_ms;
    fl_wg_framer *framer;
    fl_upstream *up;          /* TCP through an upstream proxy (owned copy), NULL = direct */
    char host[256];
    int port;
} sock_tr;

static long long mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void seterr(fl_wg_transport *t, const char *what) {
    snprintf(t->last_error, sizeof t->last_error, "%s: %s", what, strerror(errno));
}

static void st_close_fd(sock_tr *s) {
    if (s->fd >= 0) close(s->fd);
    s->fd = -1;
    if (s->framer) fl_wg_framer_reset(s->framer);
}

/* write all bytes with a deadline (stream sockets are non-blocking) */
static int write_all(sock_tr *s, const uint8_t *p, size_t n, int deadline_ms) {
    long long end = mono_ms() + deadline_ms;
    while (n) {
        ssize_t w = send(s->fd, p, n, MSG_NOSIGNAL);
        if (w > 0) { p += w; n -= (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            long long left = end - mono_ms();
            if (left <= 0) { errno = ETIMEDOUT; return -1; }
            struct pollfd pf = { s->fd, POLLOUT, 0 };
            poll(&pf, 1, (int)left);
            continue;
        }
        return -1;
    }
    return 0;
}

static int tcp_dial(sock_tr *s) {
    if (s->up) {
        char e[sizeof s->base.last_error];
        int pfd = fl_upstream_dial(s->up, s->host, s->port, 5000, e, sizeof e);
        if (pfd < 0) { memcpy(s->base.last_error, e, sizeof e); s->base.last_error[sizeof s->base.last_error - 1] = 0; return -1; }
        set_nonblock(pfd);
        int on = 1;
        setsockopt(pfd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
        s->fd = pfd;
        s->last_rx_ms = mono_ms();
        fl_wg_framer_reset(s->framer);
        return 0;
    }
    int fd = socket(s->addr.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { seterr(&s->base, "socket"); return -1; }
    set_nonblock(fd);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (connect(fd, (struct sockaddr *)&s->addr, s->addrlen) < 0 && errno != EINPROGRESS) {
        seterr(&s->base, "connect"); close(fd); return -1;
    }
    struct pollfd pf = { fd, POLLOUT, 0 };
    int pr = poll(&pf, 1, 1000);                         /* dial timeout 1 s (§1.5) */
    int soerr = 0;
    socklen_t sl = sizeof soerr;
    if (pr <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) < 0 || soerr) {
        errno = pr == 0 ? ETIMEDOUT : (soerr ? soerr : errno);
        seterr(&s->base, "tcp dial");
        close(fd);
        return -1;
    }
    s->fd = fd;
    s->last_rx_ms = mono_ms();
    fl_wg_framer_reset(s->framer);
    return 0;
}

static int st_send(fl_wg_transport *t, const uint8_t *m, size_t n) {
    sock_tr *s = (sock_tr *)t;
    if (!s->framed) {
        if (s->fd < 0) return -1;
        ssize_t w = send(s->fd, m, n, MSG_NOSIGNAL);
        if (w != (ssize_t)n) { seterr(t, "send"); return -1; }
        t->tx_bytes += n;
        return 0;
    }
    if (s->fd < 0 && (!s->lazy || tcp_dial(s))) return -1;
    uint8_t hdr[4] = { (uint8_t)n, (uint8_t)(n >> 8), (uint8_t)(n >> 16), (uint8_t)(n >> 24) };
    if (n == 0 || n > FL_WG_FRAME_MAX) return -1;
    if (write_all(s, hdr, 4, 10000) || write_all(s, m, n, 10000)) {   /* 10 s write deadline */
        seterr(t, "tcp write");
        st_close_fd(s);
        return -1;
    }
    t->tx_bytes += n + 4;
    return 0;
}

static long st_recv(fl_wg_transport *t, uint8_t *out, size_t cap) {
    sock_tr *s = (sock_tr *)t;
    if (s->fd < 0) return 0;
    if (!s->framed) {
        ssize_t r = recv(s->fd, out, cap, MSG_DONTWAIT);
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
            if (errno == ECONNREFUSED) return 0;          /* ICMP unreachable on UDP: keep going */
            seterr(t, "recv");
            return -1;
        }
        if (r == 0) return 0;
        t->rx_bytes += (uint64_t)r;
        return r;
    }
    long got = fl_wg_framer_pop(s->framer, out, cap);
    if (got != 0) {
        if (got < 0) { snprintf(t->last_error, sizeof t->last_error, "bad frame length"); st_close_fd(s); }
        return got;
    }
    uint8_t tmp[16384];
    ssize_t r = recv(s->fd, tmp, sizeof tmp, MSG_DONTWAIT);
    if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            if (s->lazy && mono_ms() - s->last_rx_ms > 12000) {    /* 12 s read deadline */
                snprintf(t->last_error, sizeof t->last_error, "tcp read timeout");
                st_close_fd(s);
            }
            return 0;
        }
        seterr(t, "tcp read");
        st_close_fd(s);
        return -1;
    }
    if (r == 0) { snprintf(t->last_error, sizeof t->last_error, "tcp closed by peer"); st_close_fd(s); return -1; }
    s->last_rx_ms = mono_ms();
    t->rx_bytes += (uint64_t)r;
    if (fl_wg_framer_push(s->framer, tmp, (size_t)r)) { st_close_fd(s); return -1; }
    got = fl_wg_framer_pop(s->framer, out, cap);
    if (got < 0) { snprintf(t->last_error, sizeof t->last_error, "bad frame length"); st_close_fd(s); }
    return got;
}

static int st_pollfd(fl_wg_transport *t) { return ((sock_tr *)t)->fd; }

static void st_destroy(fl_wg_transport *t) {
    sock_tr *s = (sock_tr *)t;
    st_close_fd(s);
    if (s->up) { fl_upstream_wipe(s->up); free(s->up); }
    free(s->framer);
    free(s);
}

static sock_tr *st_new(const char *kind, int framed) {
    sock_tr *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->fd = -1;
    s->framed = framed;
    if (framed && !(s->framer = calloc(1, sizeof *s->framer))) { free(s); return NULL; }
    s->base.kind = kind;
    s->base.send = st_send;
    s->base.recv = st_recv;
    s->base.pollfd = st_pollfd;
    s->base.destroy = st_destroy;
    return s;
}

static int resolve(const char *host, int port, int socktype, struct sockaddr_storage *ss, socklen_t *len,
                   char *err, size_t errcap) {
    struct addrinfo hints = {0}, *ai = NULL;
    char ps[16];
    snprintf(ps, sizeof ps, "%d", port);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = socktype;
    int rc = getaddrinfo(host, ps, &hints, &ai);
    if (rc || !ai) {
        if (err) snprintf(err, errcap, "resolve %s: %s", host, gai_strerror(rc));
        return -1;
    }
    memcpy(ss, ai->ai_addr, ai->ai_addrlen);
    *len = ai->ai_addrlen;
    freeaddrinfo(ai);
    return 0;
}

fl_wg_transport *fl_wg_udp_open(const char *host, int port, char *err, size_t errcap) {
    sock_tr *s = st_new("udp", 0);
    if (!s) return NULL;
    if (resolve(host, port, SOCK_DGRAM, &s->addr, &s->addrlen, err, errcap)) { st_destroy(&s->base); return NULL; }
    s->fd = socket(s->addr.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s->fd < 0 || connect(s->fd, (struct sockaddr *)&s->addr, s->addrlen) < 0) {
        if (err) snprintf(err, errcap, "udp socket: %s", strerror(errno));
        st_destroy(&s->base);
        return NULL;
    }
    set_nonblock(s->fd);
    return &s->base;
}

fl_wg_transport *fl_wg_tcp_open(const char *host, int port, char *err, size_t errcap) {
    sock_tr *s = st_new("tcp", 1);
    if (!s) return NULL;
    if (resolve(host, port, SOCK_STREAM, &s->addr, &s->addrlen, err, errcap)) { st_destroy(&s->base); return NULL; }
    s->lazy = 1;
    return &s->base;
}

fl_wg_transport *fl_wg_tcp_open_via(const char *host, int port, const fl_upstream *up, char *err, size_t errcap) {
    if (!up || up->scheme == FL_UP_NONE) return fl_wg_tcp_open(host, port, err, errcap);
    sock_tr *s = st_new("tcp+proxy", 1);
    if (!s) return NULL;
    s->up = malloc(sizeof *s->up);
    if (!s->up) { st_destroy(&s->base); return NULL; }
    *s->up = *up;
    fl_strlcpy(s->host, host, sizeof s->host);
    s->port = port;
    s->lazy = 1;
    return &s->base;
}

fl_wg_transport *fl_wg_fd_transport(int fd, int framed) {
    sock_tr *s = st_new(framed ? "fd-stream" : "fd-dgram", framed);
    if (!s) return NULL;
    s->fd = fd;
    set_nonblock(fd);
    s->last_rx_ms = mono_ms();
    return &s->base;
}
