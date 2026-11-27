/* fl_wg_transport.h - pluggable datagram transports for WireGuard messages
 * (SPEC_VPN.md §1.5).
 *
 *   UDP   one WireGuard message per datagram (connected UDP socket)
 *   TCP   WireGuard-over-TCP: each message is sent as LE uint32 length
 *         (1..65535) + payload on one stream. Dialled lazily (1 s timeout),
 *         re-dialled on the next send after any error. 10 s write deadline,
 *         12 s idle read deadline.
 *   FD    either framing over an fd the caller already owns (socketpair in
 *         the tests: no network needed).
 *
 * Every transport exposes a pollable fd so the data-plane loop can poll() the
 * TUN and the transport together. recv() never blocks. */
#ifndef FL_WG_TRANSPORT_H
#define FL_WG_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#define FL_WG_FRAME_MAX 65535u

/* ------------------------------------------------------------ framing (pure) */

/* write LE32(n) || payload into out (cap >= n + 4). Returns n + 4, or -1 when
 * n is 0 or larger than FL_WG_FRAME_MAX. */
long fl_wg_frame_encode(const uint8_t *payload, size_t n, uint8_t *out, size_t cap);

/* stream reassembler */
typedef struct fl_wg_framer {
    uint8_t buf[FL_WG_FRAME_MAX + 4 + 4096];
    size_t len;
    int broken;            /* a bad length was seen: the stream must be closed */
} fl_wg_framer;

void fl_wg_framer_reset(fl_wg_framer *f);
/* append received stream bytes; -1 if they do not fit (stream broken) */
int  fl_wg_framer_push(fl_wg_framer *f, const uint8_t *p, size_t n);
/* pop one complete frame into out. Returns its length, 0 when incomplete, -1
 * when the stream is broken (length 0 or > FL_WG_FRAME_MAX, or cap too small). */
long fl_wg_framer_pop(fl_wg_framer *f, uint8_t *out, size_t cap);

/* ------------------------------------------------------------ transports */

typedef struct fl_wg_transport fl_wg_transport;
struct fl_wg_transport {
    const char *kind;                       /* "udp" / "tcp" / "fd-dgram" / "fd-stream" */
    /* send one WireGuard message; 0 ok, -1 failed (dropped) */
    int  (*send)(fl_wg_transport *t, const uint8_t *m, size_t n);
    /* receive one message: >0 length, 0 nothing available now, -1 connection lost */
    long (*recv)(fl_wg_transport *t, uint8_t *out, size_t cap);
    /* fd to poll for POLLIN, -1 when there is none right now (TCP not dialled) */
    int  (*pollfd)(fl_wg_transport *t);
    void (*destroy)(fl_wg_transport *t);
    uint64_t tx_bytes, rx_bytes;            /* wire bytes incl. framing */
    char last_error[128];
};

/* UDP to host:port (numeric IPv4/IPv6 or name). NULL on error (err filled). */
fl_wg_transport *fl_wg_udp_open(const char *host, int port, char *err, size_t errcap);
/* WireGuard-over-TCP to host:port, dialled lazily on first send. */
fl_wg_transport *fl_wg_tcp_open(const char *host, int port, char *err, size_t errcap);
/* WireGuard-over-TCP dialled THROUGH an upstream proxy (SOCKS5 CONNECT /
 * HTTP CONNECT, fl_upstream.h). The host name is handed to the proxy as is
 * (no local resolution). up == NULL or scheme NONE behaves like
 * fl_wg_tcp_open. The proxy settings are copied. */
struct fl_upstream;
fl_wg_transport *fl_wg_tcp_open_via(const char *host, int port, const struct fl_upstream *up, char *err,
                                    size_t errcap);
/* Wrap an existing fd (ownership taken). framed=0: one message per read
 * (SOCK_DGRAM / SOCK_SEQPACKET); framed=1: LE32 framing over a stream. */
fl_wg_transport *fl_wg_fd_transport(int fd, int framed);

static inline void fl_wg_transport_destroy(fl_wg_transport *t) { if (t) t->destroy(t); }

#endif
