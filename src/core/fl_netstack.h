/* fl_netstack.h - a minimal user-space IPv4 TCP/UDP endpoint (phase F3,
 * "proxy mode").
 *
 * Proxy mode exposes the FeiLian tunnel as a local SOCKS5/HTTP proxy without
 * root: instead of a kernel TUN device, the WireGuard data plane is given one
 * end of a SOCK_SEQPACKET socketpair (one raw IP packet per message, the same
 * contract as a TUN fd), and this stack sits on the other end. It owns the
 * tunnel address handed out by /vpn/conn and originates TCP connections and
 * UDP datagrams from it.
 *
 * Scope (deliberately small, active-open client only):
 *   IPv4 only; no IP fragmentation/reassembly (fragments are dropped; DF is
 *   set on output); TCP: active open, MSS option, in-order receive (an
 *   out-of-order segment is dropped and re-ACKed, the peer retransmits), a
 *   fixed 64 KiB receive window without window scaling, go-back-N
 *   retransmission with an RFC 6298 RTO, fast retransmit on 3 duplicate ACKs,
 *   zero-window probing, FIN/RST handling, short TIME_WAIT; no SACK, no
 *   timestamps, no congestion control beyond the peer window (the tunnel's
 *   gateway is the only peer). UDP: send/receive by local port (used for DNS).
 *   ICMP is ignored.
 *
 * Not thread-safe: one thread (the proxy loop) drives it. No callbacks into
 * TCP from inside input: the owner polls connection state after
 * fl_ns_input()/fl_ns_tick(). */
#ifndef FL_NETSTACK_H
#define FL_NETSTACK_H

#include <stddef.h>
#include <stdint.h>

typedef struct fl_ns fl_ns;
typedef struct fl_ns_tcp fl_ns_tcp;

/* emit one IPv4 packet towards the tunnel */
typedef void (*fl_ns_output_fn)(void *user, const uint8_t *pkt, size_t n);
/* a UDP datagram arrived for local port lport (src/sport are the sender) */
typedef void (*fl_ns_udp_fn)(void *user, uint16_t lport, uint32_t src, uint16_t sport, const uint8_t *d, size_t n);

typedef enum fl_ns_tcp_state {
    FL_TCP_CLOSED = 0, FL_TCP_SYN_SENT, FL_TCP_ESTABLISHED, FL_TCP_FIN_WAIT_1, FL_TCP_FIN_WAIT_2,
    FL_TCP_CLOSE_WAIT, FL_TCP_CLOSING, FL_TCP_LAST_ACK, FL_TCP_TIME_WAIT
} fl_ns_tcp_state;

typedef struct fl_ns_stats {
    uint64_t pkts_in, pkts_out, bytes_in, bytes_out;
    uint64_t dropped;          /* malformed / not for us / bad checksum / fragments */
    uint64_t retransmits;
    uint64_t tcp_opened, tcp_active;
} fl_ns_stats;

/* local_ip in host byte order; mtu of the tunnel (576..9000) */
fl_ns *fl_ns_new(uint32_t local_ip, int mtu, fl_ns_output_fn out, void *out_user);
void   fl_ns_free(fl_ns *ns);
void   fl_ns_set_udp_handler(fl_ns *ns, fl_ns_udp_fn fn, void *user);
void   fl_ns_stats_get(const fl_ns *ns, fl_ns_stats *out);

/* feed one IPv4 packet received from the tunnel */
void   fl_ns_input(fl_ns *ns, const uint8_t *pkt, size_t n, long long now_ms);
/* run timers (retransmission, probes, TIME_WAIT, orphan cleanup) */
void   fl_ns_tick(fl_ns *ns, long long now_ms);
/* earliest timer deadline (monotonic ms), or -1 when none */
long long fl_ns_next_deadline(const fl_ns *ns);

/* ---- TCP (dst / ports in host byte order) */
fl_ns_tcp *fl_ns_tcp_connect(fl_ns *ns, uint32_t dst, uint16_t dport, long long now_ms);
fl_ns_tcp_state fl_ns_tcp_get_state(const fl_ns_tcp *t);
/* 0, or ECONNREFUSED / ECONNRESET / ETIMEDOUT */
int    fl_ns_tcp_error(const fl_ns_tcp *t);
/* the handshake completed (stays 1 afterwards) */
int    fl_ns_tcp_connected(const fl_ns_tcp *t);
/* queue bytes for sending; returns how many were accepted (send buffer space) */
size_t fl_ns_tcp_write(fl_ns_tcp *t, const uint8_t *p, size_t n, long long now_ms);
size_t fl_ns_tcp_write_space(const fl_ns_tcp *t);
/* bytes queued but not yet acknowledged by the peer */
size_t fl_ns_tcp_unacked(const fl_ns_tcp *t);
/* move received in-order bytes out (frees receive window) */
size_t fl_ns_tcp_read(fl_ns_tcp *t, uint8_t *p, size_t cap, long long now_ms);
size_t fl_ns_tcp_readable(const fl_ns_tcp *t);
/* the peer sent FIN and every byte before it was read */
int    fl_ns_tcp_eof(const fl_ns_tcp *t);
/* half-close: FIN after the queued data */
void   fl_ns_tcp_shutdown(fl_ns_tcp *t, long long now_ms);
/* the owner is done with t. graceful=1: finish sending + FIN, linger at most
 * 15 s; graceful=0: send RST now. t must not be used afterwards. */
void   fl_ns_tcp_release(fl_ns_tcp *t, int graceful, long long now_ms);
uint16_t fl_ns_tcp_local_port(const fl_ns_tcp *t);

/* ---- UDP: 0 ok, -1 too large / bad args */
int fl_ns_udp_send(fl_ns *ns, uint16_t sport, uint32_t dst, uint16_t dport, const uint8_t *d, size_t n);

/* ---- helpers (pure; tests build packets with them) */
uint16_t fl_inet_checksum(const uint8_t *p, size_t n, uint32_t initial);
/* TCP/UDP checksum incl. the IPv4 pseudo header (addresses host order) */
uint16_t fl_l4_checksum(uint32_t src, uint32_t dst, uint8_t proto, const uint8_t *seg, size_t n);
/* 1 when ip (host order) is inside "a.b.c.d/len" (or a bare address) */
int fl_ipv4_in_cidr(uint32_t ip, const char *cidr);

#endif
