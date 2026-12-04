/* fl_netstack.c - see fl_netstack.h */
#include "fl_netstack.h"
#include "fl_util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RCV_BUF   (256u * 1024u)  /* receive buffer; advertised with window scaling */
#define RCV_WSCALE 2              /* 256 KiB >> 2 fits the 16-bit window field */
#define OOO_MAX   8               /* out-of-order receive blocks kept (SACK) */
#define SACK_MAX  8               /* sacked ranges tracked on the send side */
#define FRAG_MAX  4               /* concurrent fragment reassemblies */
#define FRAG_TIMEOUT_MS 30000
#define SND_BUF   (256u * 1024u)
#define RTO_INIT  1000
#define RTO_MIN   300
#define RTO_MAX   60000
#define SYN_TRIES 6
#define DATA_TRIES 10
#define TIME_WAIT_MS 2000
#define LINGER_MS 15000

#define F_FIN 0x01
#define F_SYN 0x02
#define F_RST 0x04
#define F_PSH 0x08
#define F_ACK 0x10

struct fl_ns_tcp {
    fl_ns_tcp *next;
    fl_ns *ns;
    fl_ns_tcp_state state;
    int err;
    int was_connected;
    int orphan;
    long long orphan_deadline;
    long long tw_deadline;

    uint32_t rip;
    uint8_t rip6[16];
    int is6;
    uint16_t rport, lport;

    uint32_t iss, snd_una, snd_nxt, snd_max;
    uint32_t snd_wnd;
    uint32_t rcv_nxt;
    uint16_t mss;
    uint16_t adv_wnd;
    int ws_ok, sack_ok;
    uint8_t snd_wscale;
    uint32_t cwnd, ssthresh;     /* congestion window / threshold (bytes) */
    int in_recovery;
    uint32_t recover_seq;
    struct { uint32_t l, r; } sacked[SACK_MAX];
    int nsacked;
    struct { uint32_t seq; uint16_t len; uint8_t *data; } ooo[OOO_MAX];
    int nooo;
    size_t ooo_bytes;
    int fin_pending;
    uint32_t fin_seq;

    uint8_t *sbuf;               /* bytes from seq data_base(=snd_una after SYN) */
    size_t slen;
    uint8_t *rbuf;               /* ring */
    size_t rhead, rlen;

    int fin_wanted, fin_sent, fin_acked, peer_fin;

    long long rto_deadline;      /* 0 = timer off */
    int rto_ms;
    int retries;
    int dupacks;
    int srtt, rttvar;            /* ms, 0 = no sample yet */
    uint32_t rtt_seq;
    long long rtt_start;         /* 0 = no measurement running */
};

typedef struct frag_entry {
    int used, v6;
    uint8_t proto;
    uint32_t id;
    uint32_t src4, dst4;
    uint8_t src6[16], dst6[16];
    size_t total;                /* 0 = last fragment not seen yet */
    size_t have;
    long long deadline;
    uint8_t *buf;                /* 65535 bytes, allocated on first use */
    uint8_t *seen;               /* one bit per byte */
} frag_entry;

struct fl_ns {
    uint32_t ip;
    uint8_t ip6[16];
    int has6;
    int mtu;
    fl_ns_output_fn out;
    void *out_user;
    fl_ns_udp_fn udp_fn;
    void *udp_user;
    fl_ns_udp6_fn udp6_fn;
    void *udp6_user;
    fl_ns_tcp *conns;
    uint16_t next_port;
    uint16_t ip_id;
    uint32_t frag_id6;
    uint8_t *obuf;
    frag_entry frags[FRAG_MAX];
    fl_ns_stats st;
};

/* ------------------------------------------------------------ helpers */

static int seq_lt(uint32_t a, uint32_t b) { return (int32_t)(a - b) < 0; }
static int seq_le(uint32_t a, uint32_t b) { return (int32_t)(a - b) <= 0; }
static int seq_gt(uint32_t a, uint32_t b) { return (int32_t)(a - b) > 0; }
static int seq_ge(uint32_t a, uint32_t b) { return (int32_t)(a - b) >= 0; }

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

uint16_t fl_inet_checksum(const uint8_t *p, size_t n, uint32_t sum) {
    while (n > 1) { sum += (uint32_t)(p[0] << 8 | p[1]); p += 2; n -= 2; }
    if (n) sum += (uint32_t)(p[0] << 8);
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

uint16_t fl_l4_checksum(uint32_t src, uint32_t dst, uint8_t proto, const uint8_t *seg, size_t n) {
    uint32_t sum = (src >> 16) + (src & 0xffff) + (dst >> 16) + (dst & 0xffff) + proto + (uint32_t)n;
    return fl_inet_checksum(seg, n, sum);
}

uint16_t fl_l4_checksum6(const uint8_t src[16], const uint8_t dst[16], uint8_t proto, const uint8_t *seg, size_t n) {
    uint32_t sum = proto + (uint32_t)n;
    for (int i = 0; i < 16; i += 2) {
        sum += (uint32_t)(src[i] << 8 | src[i + 1]);
        sum += (uint32_t)(dst[i] << 8 | dst[i + 1]);
    }
    return fl_inet_checksum(seg, n, sum);
}

int fl_ipv6_in_cidr(const uint8_t addr[16], const char *cidr) {
    if (!addr || !cidr) return 0;
    char buf[80];
    fl_strlcpy(buf, cidr, sizeof buf);
    int len = 128;
    char *sl = strchr(buf, '/');
    if (sl) {
        *sl = 0;
        char *end = NULL;
        long l = strtol(sl + 1, &end, 10);
        if (end == sl + 1 || *end || l < 0 || l > 128) return 0;
        len = (int)l;
    }
    uint8_t net[16];
    if (inet_pton(AF_INET6, buf, net) != 1) return 0;
    int full = len / 8, rem = len % 8;
    if (full && memcmp(addr, net, (size_t)full)) return 0;
    if (rem) {
        uint8_t m = (uint8_t)(0xffu << (8 - rem));
        if ((addr[full] & m) != (net[full] & m)) return 0;
    }
    return 1;
}

int fl_ipv4_in_cidr(uint32_t ip, const char *cidr) {
    if (!cidr) return 0;
    char buf[64];
    fl_strlcpy(buf, cidr, sizeof buf);
    int len = 32;
    char *sl = strchr(buf, '/');
    if (sl) {
        *sl = 0;
        char *end = NULL;
        long l = strtol(sl + 1, &end, 10);
        if (end == sl + 1 || l < 0 || l > 32) {
            /* dotted mask "255.255.0.0" */
            struct in_addr m;
            if (inet_pton(AF_INET, sl + 1, &m) != 1) return 0;
            uint32_t mm = ntohl(m.s_addr);
            len = 0;
            while (mm & 0x80000000u) { len++; mm <<= 1; }
        } else len = (int)l;
    }
    struct in_addr a;
    if (inet_pton(AF_INET, buf, &a) != 1) return 0;
    uint32_t net = ntohl(a.s_addr);
    uint32_t mask = len == 0 ? 0 : (0xffffffffu << (32 - len));
    return (ip & mask) == (net & mask);
}

/* ------------------------------------------------------------ stack */

fl_ns *fl_ns_new(uint32_t local_ip, int mtu, fl_ns_output_fn out, void *out_user) {
    if (mtu < 576) mtu = 576;
    if (mtu > 9000) mtu = 9000;
    fl_ns *ns = calloc(1, sizeof *ns);
    if (!ns) return NULL;
    ns->obuf = malloc(65700);   /* one max-size datagram, fragmented on emit */
    if (!ns->obuf) { free(ns); return NULL; }
    ns->ip = local_ip;
    ns->mtu = mtu;
    ns->out = out;
    ns->out_user = out_user;
    uint8_t r[4];
    fl_random_bytes(r, sizeof r);
    ns->next_port = (uint16_t)(49152 + ((r[0] << 8 | r[1]) % 16000));
    ns->ip_id = (uint16_t)(r[2] << 8 | r[3]);
    ns->frag_id6 = ((uint32_t)ns->ip_id << 16) | (uint32_t)(r[0] << 8 | r[1]);
    return ns;
}

static void tcp_free(fl_ns_tcp *t) {
    for (int i = 0; i < t->nooo; i++) free(t->ooo[i].data);
    if (t->sbuf) fl_secure_zero(t->sbuf, SND_BUF);
    if (t->rbuf) fl_secure_zero(t->rbuf, RCV_BUF);
    free(t->sbuf);
    free(t->rbuf);
    free(t);
}

void fl_ns_free(fl_ns *ns) {
    if (!ns) return;
    fl_ns_tcp *t = ns->conns;
    while (t) { fl_ns_tcp *n = t->next; tcp_free(t); t = n; }
    for (int i = 0; i < FRAG_MAX; i++) { free(ns->frags[i].buf); free(ns->frags[i].seen); }
    free(ns->obuf);
    free(ns);
}

void fl_ns_set_udp_handler(fl_ns *ns, fl_ns_udp_fn fn, void *user) { ns->udp_fn = fn; ns->udp_user = user; }
void fl_ns_set_udp6_handler(fl_ns *ns, fl_ns_udp6_fn fn, void *user) { ns->udp6_fn = fn; ns->udp6_user = user; }
void fl_ns_set_ipv6(fl_ns *ns, const uint8_t addr[16]) {
    if (addr) { memcpy(ns->ip6, addr, 16); ns->has6 = 1; }
    else { memset(ns->ip6, 0, 16); ns->has6 = 0; }
}
int fl_ns_has_ipv6(const fl_ns *ns) { return ns && ns->has6; }

void fl_ns_stats_get(const fl_ns *ns, fl_ns_stats *out) {
    *out = ns->st;
    uint64_t a = 0;
    for (fl_ns_tcp *t = ns->conns; t; t = t->next) if (!t->orphan) a++;
    out->tcp_active = a;
}

static void emit_raw(fl_ns *ns, const uint8_t *pkt, size_t total) {
    ns->st.pkts_out++;
    ns->st.bytes_out += total;
    if (ns->out) ns->out(ns->out_user, pkt, total);
}

/* IPv4 emit, fragmenting when the payload exceeds the MTU (large UDP).
 * l4 may point into ns->obuf+64; fragment chunks are memmoved down. */
static void emit_ip(fl_ns *ns, uint8_t proto, uint32_t dst, const uint8_t *l4, size_t l4len) {
    if (20 + l4len <= (size_t)ns->mtu) {
        uint8_t *p = ns->obuf;
        p[0] = 0x45; p[1] = 0;
        put16(p + 2, (uint16_t)(20 + l4len));
        put16(p + 4, ns->ip_id++);
        put16(p + 6, 0x4000);              /* DF */
        p[8] = 64; p[9] = proto;
        put16(p + 10, 0);
        put32(p + 12, ns->ip);
        put32(p + 16, dst);
        put16(p + 10, fl_inet_checksum(p, 20, 0));
        if (l4 != p + 20) memmove(p + 20, l4, l4len);
        emit_raw(ns, p, 20 + l4len);
        return;
    }
    size_t chunk = ((size_t)(ns->mtu - 20) / 8) * 8;
    uint16_t id = ns->ip_id++;
    for (size_t off = 0; off < l4len; off += chunk) {
        size_t n = l4len - off < chunk ? l4len - off : chunk;
        int more = off + n < l4len;
        uint8_t *p = ns->obuf;
        /* copy the chunk first: l4 may live in obuf and later chunks must
         * survive this fragment's header+payload overwriting earlier bytes */
        memmove(p + 20, l4 + off, n);
        p[0] = 0x45; p[1] = 0;
        put16(p + 2, (uint16_t)(20 + n));
        put16(p + 4, id);
        put16(p + 6, (uint16_t)((more ? 0x2000 : 0) | (off / 8)));
        p[8] = 64; p[9] = proto;
        put16(p + 10, 0);
        put32(p + 12, ns->ip);
        put32(p + 16, dst);
        put16(p + 10, fl_inet_checksum(p, 20, 0));
        ns->st.frags_out++;
        emit_raw(ns, p, 20 + n);
    }
}

/* IPv6 emit, with a fragment header when the payload exceeds the MTU */
static void emit_ip6(fl_ns *ns, uint8_t proto, const uint8_t dst[16], const uint8_t *l4, size_t l4len) {
    if (40 + l4len <= (size_t)ns->mtu) {
        uint8_t *p = ns->obuf;
        memset(p, 0, 40);
        p[0] = 0x60;
        put16(p + 4, (uint16_t)l4len);
        p[6] = proto;
        p[7] = 64;
        memcpy(p + 8, ns->ip6, 16);
        memcpy(p + 24, dst, 16);
        if (l4 != p + 40) memmove(p + 40, l4, l4len);
        emit_raw(ns, p, 40 + l4len);
        return;
    }
    size_t chunk = ((size_t)(ns->mtu - 48) / 8) * 8;
    uint32_t id = ns->frag_id6++;
    for (size_t off = 0; off < l4len; off += chunk) {
        size_t n = l4len - off < chunk ? l4len - off : chunk;
        int more = off + n < l4len;
        uint8_t *p = ns->obuf;
        memmove(p + 48, l4 + off, n);
        memset(p, 0, 48);
        p[0] = 0x60;
        put16(p + 4, (uint16_t)(8 + n));
        p[6] = 44;                          /* fragment header */
        p[7] = 64;
        memcpy(p + 8, ns->ip6, 16);
        memcpy(p + 24, dst, 16);
        p[40] = proto;
        put16(p + 42, (uint16_t)(((off / 8) << 3) | (more ? 1 : 0)));
        put32(p + 44, id);
        ns->st.frags_out++;
        emit_raw(ns, p, 48 + n);
    }
}

/* ------------------------------------------------------------ TCP output */

static size_t rcv_free(const fl_ns_tcp *t) {
    size_t used = t->rlen + t->ooo_bytes;
    return used < RCV_BUF ? RCV_BUF - used : 0;
}

/* window field to advertise (scaled once window scaling is negotiated) */
static uint16_t adv_window(const fl_ns_tcp *t, uint8_t flags) {
    if (flags & F_RST) return 0;
    size_t f = rcv_free(t);
    if ((flags & F_SYN) || !t->ws_ok) return (uint16_t)(f > 65535 ? 65535 : f);
    f >>= RCV_WSCALE;
    return (uint16_t)(f > 65535 ? 65535 : f);
}

static uint32_t peer_window(const fl_ns_tcp *t, uint16_t win) {
    return t->ws_ok ? ((uint32_t)win << t->snd_wscale) : win;
}

static void tcp_send(fl_ns_tcp *t, uint32_t seq, uint8_t flags, const uint8_t *data, size_t len) {
    fl_ns *ns = t->ns;
    uint8_t *seg = ns->obuf + 64;
    size_t hl = 20;
    if (flags & F_SYN) hl = 32;                       /* MSS + WS + SACK-permitted */
    else if (t->sack_ok && t->nooo && (flags & F_ACK)) {
        int blocks = t->nooo < 3 ? t->nooo : 3;
        hl = 20 + 4 + (size_t)blocks * 8;             /* NOP NOP SACK */
    }
    put16(seg, t->lport);
    put16(seg + 2, t->rport);
    put32(seg + 4, seq);
    put32(seg + 8, (flags & F_ACK) ? t->rcv_nxt : 0);
    seg[12] = (uint8_t)((hl / 4) << 4);
    seg[13] = flags;
    t->adv_wnd = adv_window(t, flags);
    put16(seg + 14, t->adv_wnd);
    put16(seg + 16, 0);
    put16(seg + 18, 0);
    if (flags & F_SYN) {
        uint8_t *o = seg + 20;
        o[0] = 2; o[1] = 4;
        put16(o + 2, (uint16_t)(ns->mtu - (t->is6 ? 60 : 40)));   /* MSS */
        o[4] = 3; o[5] = 3; o[6] = RCV_WSCALE;                    /* window scale */
        o[7] = 4; o[8] = 2;                                       /* SACK permitted */
        o[9] = o[10] = o[11] = 1;                                 /* NOP padding */
    } else if (hl > 20) {
        /* SACK blocks for the out-of-order ranges we hold, in seq order */
        uint32_t ls[OOO_MAX], rs[OOO_MAX];
        int nb = 0;
        for (int i = 0; i < t->nooo; i++) { ls[nb] = t->ooo[i].seq; rs[nb] = t->ooo[i].seq + t->ooo[i].len; nb++; }
        for (int i = 0; i < nb; i++)
            for (int j = i + 1; j < nb; j++)
                if (seq_lt(ls[j], ls[i])) {
                    uint32_t x = ls[i]; ls[i] = ls[j]; ls[j] = x;
                    x = rs[i]; rs[i] = rs[j]; rs[j] = x;
                }
        int blocks = nb < 3 ? nb : 3;
        uint8_t *o = seg + 20;
        o[0] = 1; o[1] = 1; o[2] = 5; o[3] = (uint8_t)(2 + blocks * 8);
        for (int i = 0; i < blocks; i++) { put32(o + 4 + i * 8, ls[i]); put32(o + 8 + i * 8, rs[i]); }
    }
    if (len) memcpy(seg + hl, data, len);
    if (t->is6) {
        put16(seg + 16, fl_l4_checksum6(ns->ip6, t->rip6, 6, seg, hl + len));
        emit_ip6(ns, 6, t->rip6, seg, hl + len);
    } else {
        put16(seg + 16, fl_l4_checksum(ns->ip, t->rip, 6, seg, hl + len));
        emit_ip(ns, 6, t->rip, seg, hl + len);
    }
}

static void send_ack(fl_ns_tcp *t) { tcp_send(t, t->snd_nxt, F_ACK, NULL, 0); }

static void arm_rto(fl_ns_tcp *t, long long now) {
    if (!t->rto_deadline) t->rto_deadline = now + t->rto_ms;
}

/* bytes in [lo,hi) the peer has SACKed */
static uint32_t sacked_between(const fl_ns_tcp *t, uint32_t lo, uint32_t hi) {
    uint32_t n = 0;
    for (int i = 0; i < t->nsacked; i++) {
        uint32_t l = seq_gt(t->sacked[i].l, lo) ? t->sacked[i].l : lo;
        uint32_t r = seq_lt(t->sacked[i].r, hi) ? t->sacked[i].r : hi;
        if (seq_gt(r, l)) n += r - l;
    }
    return n;
}

static uint32_t flight_size(const fl_ns_tcp *t) {
    uint32_t span = t->snd_max - t->snd_una;
    uint32_t sk = sacked_between(t, t->snd_una, t->snd_max);
    return span > sk ? span - sk : 0;
}

/* Reno-style congestion control */
static void cc_on_ack(fl_ns_tcp *t, uint32_t acked) {
    if (!acked) return;
    if (t->cwnd < t->ssthresh) {
        uint32_t inc = acked < t->mss ? acked : t->mss;      /* slow start */
        t->cwnd += inc;
    } else {
        uint32_t inc = (uint32_t)(((uint64_t)t->mss * acked) / (t->cwnd ? t->cwnd : t->mss));
        t->cwnd += inc ? inc : 1;                            /* AIMD */
    }
    if (t->cwnd > SND_BUF) t->cwnd = SND_BUF;
}

static void cc_on_loss(fl_ns_tcp *t, int timeout) {
    uint32_t half = flight_size(t) / 2;
    t->ssthresh = half > 2u * t->mss ? half : 2u * t->mss;
    t->cwnd = timeout ? t->mss : t->ssthresh;
    if (t->cwnd < t->mss) t->cwnd = t->mss;
}

/* send what the window allows; force_one: a zero-window probe / retransmit
 * that ignores a closed window for one segment */
static void tcp_output(fl_ns_tcp *t, long long now, int force_one) {
    if (t->state == FL_TCP_CLOSED || t->state == FL_TCP_SYN_SENT || t->state == FL_TCP_TIME_WAIT) return;
    int can_data = t->state == FL_TCP_ESTABLISHED || t->state == FL_TCP_CLOSE_WAIT ||
                   t->state == FL_TCP_FIN_WAIT_1 || t->state == FL_TCP_LAST_ACK || t->state == FL_TCP_CLOSING;
    if (!can_data) return;
    uint32_t wnd = t->snd_wnd < t->cwnd ? t->snd_wnd : t->cwnd;
    if (force_one && wnd == 0) wnd = 1;
    for (;;) {
        /* never resend bytes the peer already SACKed */
        for (int i = 0; i < t->nsacked; i++)
            if (seq_le(t->sacked[i].l, t->snd_nxt) && seq_lt(t->snd_nxt, t->sacked[i].r) &&
                seq_le(t->sacked[i].r, t->snd_max))
                t->snd_nxt = t->sacked[i].r;
        size_t off = (size_t)(t->snd_nxt - t->snd_una);
        if (off > t->slen) off = t->slen;   /* FIN already counted */
        uint32_t inflight = (t->snd_nxt - t->snd_una) - sacked_between(t, t->snd_una, t->snd_nxt);
        if (off < t->slen && inflight < wnd) {
            size_t len = t->slen - off;
            if (len > t->mss) len = t->mss;
            if (len > wnd - inflight) len = wnd - inflight;
            tcp_send(t, t->snd_nxt, F_ACK | F_PSH, t->sbuf + off, len);
            if (!t->rtt_start && seq_le(t->snd_max, t->snd_nxt)) { t->rtt_seq = t->snd_nxt; t->rtt_start = now; }
            t->snd_nxt += (uint32_t)len;
            if (seq_gt(t->snd_nxt, t->snd_max)) t->snd_max = t->snd_nxt;
            arm_rto(t, now);
            if (force_one) break;
            continue;
        }
        break;
    }
    size_t off = (size_t)(t->snd_nxt - t->snd_una);
    if (t->fin_wanted && !t->fin_sent && off == t->slen) {
        tcp_send(t, t->snd_nxt, F_ACK | F_FIN, NULL, 0);
        t->fin_sent = 1;
        t->snd_nxt++;
        if (seq_gt(t->snd_nxt, t->snd_max)) t->snd_max = t->snd_nxt;
        if (t->state == FL_TCP_ESTABLISHED) t->state = FL_TCP_FIN_WAIT_1;
        else if (t->state == FL_TCP_CLOSE_WAIT) t->state = FL_TCP_LAST_ACK;
        arm_rto(t, now);
    }
}

static void tcp_set_closed(fl_ns_tcp *t, int err) {
    t->state = FL_TCP_CLOSED;
    if (err && !t->err) t->err = err;
    t->rto_deadline = 0;
}

static void tcp_send_rst(fl_ns_tcp *t) {
    if (t->state == FL_TCP_CLOSED || t->state == FL_TCP_SYN_SENT) {
        if (t->state == FL_TCP_SYN_SENT) tcp_send(t, t->snd_nxt, F_RST, NULL, 0);
        return;
    }
    tcp_send(t, t->snd_nxt, F_RST | F_ACK, NULL, 0);
}

/* ------------------------------------------------------------ TCP API */

static fl_ns_tcp *tcp_connect_common(fl_ns *ns, int is6, uint32_t dst, const uint8_t dst6[16],
                                     uint16_t dport, long long now) {
    fl_ns_tcp *t = calloc(1, sizeof *t);
    if (!t) return NULL;
    t->sbuf = malloc(SND_BUF);
    t->rbuf = malloc(RCV_BUF);
    if (!t->sbuf || !t->rbuf) { tcp_free(t); return NULL; }
    t->ns = ns;
    t->is6 = is6;
    t->rip = dst;
    if (dst6) memcpy(t->rip6, dst6, 16);
    t->rport = dport;
    /* pick a free local port */
    for (int tries = 0; tries < 16384; tries++) {
        uint16_t p = ns->next_port++;
        if (ns->next_port < 49152) ns->next_port = 49152;
        int used = 0;
        for (fl_ns_tcp *x = ns->conns; x; x = x->next)
            if (x->lport == p && x->is6 == is6 && x->rport == dport &&
                (is6 ? !memcmp(x->rip6, dst6, 16) : x->rip == dst)) { used = 1; break; }
        if (!used) { t->lport = p; break; }
    }
    if (!t->lport) { tcp_free(t); return NULL; }
    uint8_t r[4];
    fl_random_bytes(r, sizeof r);
    t->iss = get32(r);
    t->snd_una = t->iss;
    t->snd_nxt = t->iss + 1;
    t->snd_max = t->snd_nxt;
    t->mss = 536;
    t->cwnd = 14600;                 /* initial window, refined at SYN-ACK */
    t->ssthresh = SND_BUF;
    t->rto_ms = RTO_INIT;
    t->state = FL_TCP_SYN_SENT;
    t->next = ns->conns;
    ns->conns = t;
    ns->st.tcp_opened++;
    tcp_send(t, t->iss, F_SYN, NULL, 0);
    t->rto_deadline = now + t->rto_ms;
    return t;
}

fl_ns_tcp *fl_ns_tcp_connect(fl_ns *ns, uint32_t dst, uint16_t dport, long long now) {
    return tcp_connect_common(ns, 0, dst, NULL, dport, now);
}

fl_ns_tcp *fl_ns_tcp_connect6(fl_ns *ns, const uint8_t dst[16], uint16_t dport, long long now) {
    if (!ns->has6 || !dst) return NULL;
    return tcp_connect_common(ns, 1, 0, dst, dport, now);
}

fl_ns_tcp_state fl_ns_tcp_get_state(const fl_ns_tcp *t) { return t->state; }
int fl_ns_tcp_error(const fl_ns_tcp *t) { return t->err; }
int fl_ns_tcp_connected(const fl_ns_tcp *t) { return t->was_connected; }
uint16_t fl_ns_tcp_local_port(const fl_ns_tcp *t) { return t->lport; }
size_t fl_ns_tcp_readable(const fl_ns_tcp *t) { return t->rlen; }
size_t fl_ns_tcp_unacked(const fl_ns_tcp *t) { return t->slen; }
int fl_ns_tcp_eof(const fl_ns_tcp *t) { return t->peer_fin && t->rlen == 0; }

size_t fl_ns_tcp_write_space(const fl_ns_tcp *t) {
    if (t->fin_wanted || t->err) return 0;
    if (t->state != FL_TCP_ESTABLISHED && t->state != FL_TCP_CLOSE_WAIT && t->state != FL_TCP_SYN_SENT) return 0;
    return SND_BUF - t->slen;
}

size_t fl_ns_tcp_write(fl_ns_tcp *t, const uint8_t *p, size_t n, long long now) {
    size_t sp = fl_ns_tcp_write_space(t);
    if (n > sp) n = sp;
    if (!n) return 0;
    memcpy(t->sbuf + t->slen, p, n);
    t->slen += n;
    tcp_output(t, now, 0);
    return n;
}

size_t fl_ns_tcp_read(fl_ns_tcp *t, uint8_t *p, size_t cap, long long now) {
    (void)now;
    size_t n = t->rlen < cap ? t->rlen : cap;
    for (size_t i = 0; i < n; i++) p[i] = t->rbuf[(t->rhead + i) % RCV_BUF];
    t->rhead = (t->rhead + n) % RCV_BUF;
    t->rlen -= n;
    /* window update when the advertised window was nearly closed */
    if (n && t->state != FL_TCP_CLOSED && t->state != FL_TCP_SYN_SENT &&
        adv_window(t, F_ACK) > t->adv_wnd + (uint16_t)(t->mss >> (t->ws_ok ? RCV_WSCALE : 0)) &&
        rcv_free(t) >= (size_t)t->mss * 2)
        send_ack(t);
    return n;
}

void fl_ns_tcp_shutdown(fl_ns_tcp *t, long long now) {
    if (t->fin_wanted) return;
    t->fin_wanted = 1;
    tcp_output(t, now, 0);
}

void fl_ns_tcp_release(fl_ns_tcp *t, int graceful, long long now) {
    if (!t) return;
    t->orphan = 1;
    t->orphan_deadline = now + LINGER_MS;
    if (t->state == FL_TCP_CLOSED || t->state == FL_TCP_TIME_WAIT) return;
    if (graceful && t->state != FL_TCP_SYN_SENT) {
        fl_ns_tcp_shutdown(t, now);
        /* nobody will read any more: drop what is buffered, keep the window open */
        t->rlen = 0;
    } else {
        tcp_send_rst(t);
        tcp_set_closed(t, 0);
    }
}

/* ------------------------------------------------------------ TCP input */

static void rtt_sample(fl_ns_tcp *t, long long now) {
    int r = (int)(now - t->rtt_start);
    if (r < 1) r = 1;
    if (!t->srtt) { t->srtt = r; t->rttvar = r / 2; }
    else {
        int d = t->srtt - r;
        if (d < 0) d = -d;
        t->rttvar = (3 * t->rttvar + d) / 4;
        t->srtt = (7 * t->srtt + r) / 8;
    }
    int rto = t->srtt + (4 * t->rttvar > 10 ? 4 * t->rttvar : 10);
    if (rto < RTO_MIN) rto = RTO_MIN;
    if (rto > RTO_MAX) rto = RTO_MAX;
    t->rto_ms = rto;
    t->rtt_start = 0;
}

/* SYN-ACK options: MSS, window scale, SACK-permitted */
static void parse_syn_options(fl_ns_tcp *t, const uint8_t *opt, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint8_t k = opt[i];
        if (k == 0) break;
        if (k == 1) { i++; continue; }
        if (i + 1 >= n) break;
        uint8_t l = opt[i + 1];
        if (l < 2 || i + l > n) break;
        if (k == 2 && l == 4) {
            uint16_t m = get16(opt + i + 2);
            if (m >= 64) t->mss = m;
        } else if (k == 3 && l == 3) {
            t->snd_wscale = opt[i + 2] > 14 ? 14 : opt[i + 2];
            t->ws_ok = 1;
        } else if (k == 4 && l == 2) {
            t->sack_ok = 1;
        }
        i += l;
    }
    uint16_t cap = (uint16_t)(t->ns->mtu - (t->is6 ? 60 : 40));
    if (t->mss > cap) t->mss = cap;
    uint32_t iw = 10u * t->mss;
    if (iw < 14600) iw = 14600;
    if (iw > 10u * 1460) iw = 10u * 1460;
    t->cwnd = iw;
}

/* record SACK blocks from an ACK segment (clipped to what we sent) */
static void parse_sack(fl_ns_tcp *t, const uint8_t *opt, size_t n) {
    if (!t->sack_ok) return;
    size_t i = 0;
    while (i < n) {
        uint8_t k = opt[i];
        if (k == 0) break;
        if (k == 1) { i++; continue; }
        if (i + 1 >= n) break;
        uint8_t l = opt[i + 1];
        if (l < 2 || i + l > n) break;
        if (k == 5 && l >= 10 && ((l - 2) % 8) == 0) {
            for (size_t b = i + 2; b + 8 <= i + l; b += 8) {
                uint32_t lo = get32(opt + b), hi = get32(opt + b + 4);
                if (seq_lt(lo, t->snd_una)) lo = t->snd_una;
                if (seq_gt(hi, t->snd_max)) hi = t->snd_max;
                if (!seq_gt(hi, lo)) continue;
                int merged = 0;
                for (int j = 0; j < t->nsacked; j++) {
                    if (seq_le(t->sacked[j].l, hi) && seq_le(lo, t->sacked[j].r)) {
                        if (seq_lt(lo, t->sacked[j].l)) t->sacked[j].l = lo;
                        if (seq_gt(hi, t->sacked[j].r)) t->sacked[j].r = hi;
                        merged = 1;
                        break;
                    }
                }
                if (!merged && t->nsacked < SACK_MAX) {
                    t->sacked[t->nsacked].l = lo;
                    t->sacked[t->nsacked].r = hi;
                    t->nsacked++;
                }
            }
        }
        i += l;
    }
}

static void prune_sacked(fl_ns_tcp *t) {
    int w = 0;
    for (int i = 0; i < t->nsacked; i++) {
        if (seq_le(t->sacked[i].r, t->snd_una)) continue;
        if (seq_lt(t->sacked[i].l, t->snd_una)) t->sacked[i].l = t->snd_una;
        t->sacked[w++] = t->sacked[i];
    }
    t->nsacked = w;
}

/* ---- out-of-order receive buffering */
static void ooo_drop(fl_ns_tcp *t, int i) {
    free(t->ooo[i].data);
    t->ooo_bytes -= t->ooo[i].len;
    memmove(&t->ooo[i], &t->ooo[i + 1], sizeof t->ooo[0] * (size_t)(t->nooo - i - 1));
    t->nooo--;
}

static void ooo_store(fl_ns_tcp *t, uint32_t seq, const uint8_t *data, size_t len) {
    uint32_t win_end = t->rcv_nxt + (uint32_t)rcv_free(t) + (uint32_t)t->ooo_bytes;
    if (seq_gt(seq + (uint32_t)len, win_end)) {
        if (seq_ge(win_end, seq)) len = win_end - seq;
        else return;
    }
    if (!len) return;
    /* trim overlap with blocks already held */
    for (int i = 0; i < t->nooo; i++) {
        uint32_t bl = t->ooo[i].seq, br = bl + t->ooo[i].len;
        if (seq_le(seq, bl) && seq_ge(seq + (uint32_t)len, br)) continue;   /* covers it: keep ours */
        if (seq_ge(seq, bl) && seq_le(seq + (uint32_t)len, br)) return;     /* fully held */
    }
    if (t->nooo >= OOO_MAX || t->ooo_bytes + len > RCV_BUF) return;
    uint8_t *copy = malloc(len);
    if (!copy) return;
    memcpy(copy, data, len);
    t->ooo[t->nooo].seq = seq;
    t->ooo[t->nooo].len = (uint16_t)len;
    t->ooo[t->nooo].data = copy;
    t->nooo++;
    t->ooo_bytes += len;
}

/* move any now-contiguous OOO bytes into the receive ring */
static void ooo_drain(fl_ns_tcp *t) {
    int progress = 1;
    while (progress) {
        progress = 0;
        for (int i = 0; i < t->nooo; i++) {
            uint32_t bl = t->ooo[i].seq, br = bl + t->ooo[i].len;
            if (seq_le(br, t->rcv_nxt)) { ooo_drop(t, i); progress = 1; break; }
            if (seq_le(bl, t->rcv_nxt)) {
                size_t skip = t->rcv_nxt - bl;
                size_t take = t->ooo[i].len - skip;
                size_t room = RCV_BUF - t->rlen;
                if (take > room) take = room;
                if (!t->orphan)
                    for (size_t k = 0; k < take; k++)
                        t->rbuf[(t->rhead + t->rlen + k) % RCV_BUF] = t->ooo[i].data[skip + k];
                if (!t->orphan) t->rlen += take;
                t->rcv_nxt += (uint32_t)take;
                ooo_drop(t, i);
                progress = 1;
                break;
            }
        }
    }
}

static void rst_for(fl_ns *ns, int is6, uint32_t src, const uint8_t src6[16], uint16_t sport, uint16_t dport,
                    uint32_t seq, uint32_t ack, uint8_t flags, size_t dlen) {
    /* RFC 793 reset generation for a segment with no connection */
    fl_ns_tcp tmp;
    memset(&tmp, 0, sizeof tmp);
    tmp.ns = ns;
    tmp.is6 = is6;
    tmp.rip = src;
    if (src6) memcpy(tmp.rip6, src6, 16);
    tmp.rport = sport;
    tmp.lport = dport;
    if (flags & F_ACK) {
        tcp_send(&tmp, ack, F_RST, NULL, 0);
    } else {
        tmp.rcv_nxt = seq + (uint32_t)dlen + ((flags & F_SYN) ? 1u : 0u) + ((flags & F_FIN) ? 1u : 0u);
        tcp_send(&tmp, 0, F_RST | F_ACK, NULL, 0);
    }
}

static void tcp_input(fl_ns *ns, int is6, uint32_t src, const uint8_t src6[16], const uint8_t *seg, size_t n,
                      long long now) {
    if (n < 20) { ns->st.dropped++; return; }
    uint16_t csum = is6 ? fl_l4_checksum6(src6, ns->ip6, 6, seg, n) : fl_l4_checksum(src, ns->ip, 6, seg, n);
    if (csum != 0) { ns->st.dropped++; return; }
    uint16_t sport = get16(seg), dport = get16(seg + 2);
    uint32_t seq = get32(seg + 4), ack = get32(seg + 8);
    size_t hl = (size_t)(seg[12] >> 4) * 4;
    uint8_t flags = seg[13];
    uint16_t win = get16(seg + 14);
    if (hl < 20 || hl > n) { ns->st.dropped++; return; }
    const uint8_t *data = seg + hl;
    size_t dlen = n - hl;

    fl_ns_tcp *t = NULL;
    for (fl_ns_tcp *x = ns->conns; x; x = x->next)
        if (x->lport == dport && x->rport == sport && x->is6 == is6 && x->state != FL_TCP_CLOSED &&
            (is6 ? !memcmp(x->rip6, src6, 16) : x->rip == src)) { t = x; break; }
    if (!t) {
        if (!(flags & F_RST)) rst_for(ns, is6, src, src6, sport, dport, seq, ack, flags, dlen);
        return;
    }

    if (t->state == FL_TCP_SYN_SENT) {
        if (flags & F_ACK) {
            if (ack != t->iss + 1) {
                if (!(flags & F_RST)) rst_for(ns, is6, src, src6, sport, dport, seq, ack, flags, dlen);
                return;
            }
            if (flags & F_RST) { tcp_set_closed(t, ECONNREFUSED); return; }
        } else if (flags & F_RST) return;
        if (!(flags & F_SYN)) return;
        if (!(flags & F_ACK)) return;   /* simultaneous open: not supported */
        t->rcv_nxt = seq + 1;
        t->snd_una = ack;
        t->snd_nxt = ack;
        t->snd_max = ack;
        parse_syn_options(t, seg + 20, hl - 20);
        t->snd_wnd = win;   /* SYN-ACK window is never scaled */
        t->state = FL_TCP_ESTABLISHED;
        t->was_connected = 1;
        t->rto_deadline = 0;
        t->retries = 0;
        t->rto_ms = RTO_INIT;
        t->rtt_start = 0;
        send_ack(t);
        tcp_output(t, now, 0);   /* data queued before the handshake finished */
        return;
    }

    /* ---- synchronized states */
    if (flags & F_RST) {
        /* accept a RST whose seq is inside the window (RFC 5961 loosely) */
        if (seq_le(t->rcv_nxt, seq) && seq_lt(seq, t->rcv_nxt + RCV_BUF + 1)) {
            if (t->state == FL_TCP_TIME_WAIT) tcp_set_closed(t, 0);
            else tcp_set_closed(t, ECONNRESET);
        }
        return;
    }
    if (flags & F_SYN) {   /* SYN in a synchronized state: challenge ACK */
        send_ack(t);
        return;
    }
    if (!(flags & F_ACK)) return;

    /* ---- ACK */
    if (seq_gt(ack, t->snd_una) && seq_le(ack, t->snd_max)) {
        uint32_t acked = ack - t->snd_una;
        size_t data_acked = acked;
        if (t->fin_sent && ack == t->snd_una + (uint32_t)t->slen + 1) {
            t->fin_acked = 1;
            data_acked = t->slen;
        }
        if (data_acked > t->slen) data_acked = t->slen;
        if (data_acked) {
            memmove(t->sbuf, t->sbuf + data_acked, t->slen - data_acked);
            t->slen -= data_acked;
        }
        if (t->rtt_start && seq_gt(ack, t->rtt_seq) && t->retries == 0) rtt_sample(t, now);
        parse_sack(t, seg + 20, hl - 20);
        cc_on_ack(t, acked);
        t->snd_una = ack;
        prune_sacked(t);
        if (t->in_recovery && seq_ge(ack, t->recover_seq)) t->in_recovery = 0;
        if (seq_lt(t->snd_nxt, t->snd_una)) t->snd_nxt = t->snd_una;
        t->retries = 0;
        t->dupacks = 0;
        t->rto_deadline = 0;
        if (t->snd_una != t->snd_max) arm_rto(t, now);
        t->snd_wnd = peer_window(t, win);
    } else if (ack == t->snd_una) {
        parse_sack(t, seg + 20, hl - 20);
        uint32_t sacked_ahead = sacked_between(t, t->snd_una, t->snd_max);
        if (dlen == 0 && !(flags & F_FIN) && t->snd_max != t->snd_una &&
            peer_window(t, win) == t->snd_wnd) {
            t->dupacks++;
            /* fast retransmit on 3 dupACKs, or when SACK shows at least
             * three segments buffered beyond the hole at snd_una */
            if ((t->dupacks >= 3 || sacked_ahead >= 3u * t->mss) && !t->in_recovery) {
                size_t len = t->slen < t->mss ? t->slen : t->mss;
                if (len) {
                    cc_on_loss(t, 0);
                    t->in_recovery = 1;
                    t->recover_seq = t->snd_max;
                    tcp_send(t, t->snd_una, F_ACK | F_PSH, t->sbuf, len);
                    ns->st.retransmits++;
                    t->rtt_start = 0;
                }
            }
        }
        t->snd_wnd = peer_window(t, win);
    } else if (seq_gt(ack, t->snd_max)) {
        send_ack(t);   /* acks something we never sent */
        return;
    }

    if (t->fin_acked) {
        if (t->state == FL_TCP_FIN_WAIT_1) t->state = FL_TCP_FIN_WAIT_2;
        else if (t->state == FL_TCP_CLOSING) { t->state = FL_TCP_TIME_WAIT; t->tw_deadline = now + TIME_WAIT_MS; }
        else if (t->state == FL_TCP_LAST_ACK) { tcp_set_closed(t, 0); return; }
    }

    /* ---- data / FIN */
    int fin = (flags & F_FIN) != 0;
    if (dlen || fin) {
        if (t->peer_fin) { send_ack(t); return; }   /* retransmitted FIN */
        if (seq_lt(seq, t->rcv_nxt)) {
            uint32_t skip = t->rcv_nxt - seq;
            if (skip >= dlen + (fin ? 1u : 0u) || (skip > dlen)) { send_ack(t); return; }
            data += skip;
            dlen -= skip;
            seq = t->rcv_nxt;
        }
        if (seq_gt(seq, t->rcv_nxt)) {
            /* out of order: buffer it and SACK it instead of dropping */
            if (dlen) ooo_store(t, seq, data, dlen);
            if (fin) { t->fin_pending = 1; t->fin_seq = seq + (uint32_t)dlen; }
            send_ack(t);
            tcp_output(t, now, 0);
            return;
        }
        size_t room = RCV_BUF - t->rlen;
        size_t take = dlen < room ? dlen : room;
        if (t->orphan) take = dlen;   /* nobody reads: accept and discard */
        for (size_t i = 0; i < take && !t->orphan; i++) t->rbuf[(t->rhead + t->rlen + i) % RCV_BUF] = data[i];
        if (!t->orphan) t->rlen += take;
        t->rcv_nxt += (uint32_t)take;
        ooo_drain(t);
        int fin_now = (fin && take == dlen) || (t->fin_pending && t->rcv_nxt == t->fin_seq);
        if (fin_now) {
            t->rcv_nxt++;
            t->peer_fin = 1;
            t->fin_pending = 0;
            if (t->state == FL_TCP_ESTABLISHED) t->state = FL_TCP_CLOSE_WAIT;
            else if (t->state == FL_TCP_FIN_WAIT_1) {
                if (t->fin_acked) { t->state = FL_TCP_TIME_WAIT; t->tw_deadline = now + TIME_WAIT_MS; }
                else t->state = FL_TCP_CLOSING;
            } else if (t->state == FL_TCP_FIN_WAIT_2) {
                t->state = FL_TCP_TIME_WAIT;
                t->tw_deadline = now + TIME_WAIT_MS;
            }
        }
        send_ack(t);
    }
    tcp_output(t, now, 0);
}

/* ------------------------------------------------------------ input / timers */

static void udp_input(fl_ns *ns, int is6, uint32_t src, const uint8_t src6[16], const uint8_t *seg, size_t n) {
    if (n < 8) { ns->st.dropped++; return; }
    size_t ul = get16(seg + 4);
    if (ul < 8 || ul > n) { ns->st.dropped++; return; }
    if (is6) {
        /* UDP checksum is mandatory in IPv6 */
        if (get16(seg + 6) == 0 || fl_l4_checksum6(src6, ns->ip6, 17, seg, ul) != 0) { ns->st.dropped++; return; }
        if (ns->udp6_fn) ns->udp6_fn(ns->udp6_user, get16(seg + 2), src6, get16(seg), seg + 8, ul - 8);
    } else {
        if (get16(seg + 6) != 0 && fl_l4_checksum(src, ns->ip, 17, seg, ul) != 0) { ns->st.dropped++; return; }
        if (ns->udp_fn) ns->udp_fn(ns->udp_user, get16(seg + 2), src, get16(seg), seg + 8, ul - 8);
    }
}

static void dispatch_l4(fl_ns *ns, int is6, uint8_t proto, uint32_t src, const uint8_t src6[16],
                        const uint8_t *seg, size_t n, long long now) {
    if (proto == 6) tcp_input(ns, is6, src, src6, seg, n, now);
    else if (proto == 17) udp_input(ns, is6, src, src6, seg, n);
    else ns->st.dropped++;
}

/* Feed one fragment; on completion dispatch the reassembled payload.
 * Bounded: FRAG_MAX concurrent, 64 KiB each, FRAG_TIMEOUT_MS lifetime,
 * overlapping fragments are dropped. */
static void frag_input(fl_ns *ns, int is6, uint8_t proto, uint32_t id, uint32_t src, uint32_t dst,
                       const uint8_t src6[16], const uint8_t dst6[16], const uint8_t *data, size_t len,
                       size_t offset, int more, long long now) {
    ns->st.frags_in++;
    if (offset + len > 65535 || (more && (len % 8))) { ns->st.dropped++; return; }
    frag_entry *e = NULL, *free_e = NULL;
    for (int i = 0; i < FRAG_MAX; i++) {
        frag_entry *x = &ns->frags[i];
        if (!x->used) { if (!free_e) free_e = x; continue; }
        if (x->v6 == is6 && x->proto == proto && x->id == id &&
            (is6 ? (!memcmp(x->src6, src6, 16) && !memcmp(x->dst6, dst6, 16))
                 : (x->src4 == src && x->dst4 == dst))) { e = x; break; }
    }
    if (!e) {
        e = free_e;
        if (!e) { ns->st.dropped++; return; }
        if (!e->buf) e->buf = malloc(65535);
        if (!e->seen) e->seen = malloc(8192);
        if (!e->buf || !e->seen) { ns->st.dropped++; return; }
        memset(e->seen, 0, 8192);
        e->used = 1;
        e->v6 = is6;
        e->proto = proto;
        e->id = id;
        e->src4 = src;
        e->dst4 = dst;
        if (src6) memcpy(e->src6, src6, 16);
        if (dst6) memcpy(e->dst6, dst6, 16);
        e->total = 0;
        e->have = 0;
        e->deadline = now + FRAG_TIMEOUT_MS;
    }
    for (size_t i = 0; i < len; i++) {
        size_t b = offset + i;
        if (e->seen[b >> 3] & (1u << (b & 7))) { ns->st.dropped++; return; }   /* overlap */
    }
    memcpy(e->buf + offset, data, len);
    for (size_t i = 0; i < len; i++) {
        size_t b = offset + i;
        e->seen[b >> 3] |= (uint8_t)(1u << (b & 7));
    }
    e->have += len;
    if (!more) e->total = offset + len;
    if (e->total && e->have >= e->total) {
        size_t total = e->total;
        uint8_t proto2 = e->proto;
        uint32_t src2 = e->src4;
        uint8_t src62[16];
        memcpy(src62, e->src6, 16);
        e->used = 0;
        ns->st.reassembled++;
        dispatch_l4(ns, is6, proto2, src2, src62, e->buf, total, now);
    }
}

void fl_ns_input(fl_ns *ns, const uint8_t *p, size_t n, long long now) {
    ns->st.pkts_in++;
    ns->st.bytes_in += n;
    if (n < 20) { ns->st.dropped++; return; }
    if ((p[0] >> 4) == 4) {
        size_t ihl = (size_t)(p[0] & 15) * 4;
        size_t total = get16(p + 2);
        if (ihl < 20 || total < ihl || total > n) { ns->st.dropped++; return; }
        if (fl_inet_checksum(p, ihl, 0) != 0) { ns->st.dropped++; return; }
        uint32_t src = get32(p + 12), dst = get32(p + 16);
        if (dst != ns->ip) { ns->st.dropped++; return; }
        uint16_t frag = get16(p + 6);
        size_t offset = (size_t)(frag & 0x1fff) * 8;
        int more = (frag & 0x2000) != 0;
        if (more || offset)
            frag_input(ns, 0, p[9], get16(p + 4), src, dst, NULL, NULL,
                       p + ihl, total - ihl, offset, more, now);
        else
            dispatch_l4(ns, 0, p[9], src, NULL, p + ihl, total - ihl, now);
        return;
    }
    if ((p[0] >> 4) != 6 || n < 40 || !ns->has6) { ns->st.dropped++; return; }
    size_t plen = get16(p + 4);
    if (40 + plen > n) { ns->st.dropped++; return; }
    if (memcmp(p + 24, ns->ip6, 16)) { ns->st.dropped++; return; }
    const uint8_t *src6 = p + 8;
    uint8_t proto = p[6];
    size_t off = 40, end = 40 + plen;
    for (int guard = 0; guard < 8; guard++) {
        if (proto == 0 || proto == 43 || proto == 60) {       /* hop-by-hop / routing / dest opts */
            if (off + 2 > end) { ns->st.dropped++; return; }
            size_t hl = ((size_t)p[off + 1] + 1) * 8;
            if (off + hl > end) { ns->st.dropped++; return; }
            proto = p[off];
            off += hl;
            continue;
        }
        if (proto == 44) {                                     /* fragment header */
            if (off + 8 > end) { ns->st.dropped++; return; }
            uint16_t fo = get16(p + off + 2);
            size_t offset = (size_t)(fo >> 3) * 8;
            int more = fo & 1;
            uint8_t inner = p[off];
            uint32_t id = get32(p + off + 4);
            if (!more && offset == 0) {                        /* atomic fragment */
                dispatch_l4(ns, 1, inner, 0, src6, p + off + 8, end - off - 8, now);
            } else {
                frag_input(ns, 1, inner, id, 0, 0, src6, ns->ip6,
                           p + off + 8, end - off - 8, offset, more, now);
            }
            return;
        }
        break;
    }
    dispatch_l4(ns, 1, proto, 0, src6, p + off, end - off, now);
}

void fl_ns_tick(fl_ns *ns, long long now) {
    for (int i = 0; i < FRAG_MAX; i++)
        if (ns->frags[i].used && now >= ns->frags[i].deadline) {
            ns->frags[i].used = 0;
            ns->st.dropped++;
        }
    fl_ns_tcp **pp = &ns->conns;
    while (*pp) {
        fl_ns_tcp *t = *pp;
        if (t->state == FL_TCP_TIME_WAIT && now >= t->tw_deadline) tcp_set_closed(t, 0);
        if (t->rto_deadline && now >= t->rto_deadline && t->state != FL_TCP_CLOSED) {
            t->rto_deadline = 0;
            t->retries++;
            t->rtt_start = 0;
            if (t->state == FL_TCP_SYN_SENT) {
                if (t->retries >= SYN_TRIES) tcp_set_closed(t, ETIMEDOUT);
                else {
                    tcp_send(t, t->iss, F_SYN, NULL, 0);
                    ns->st.retransmits++;
                }
            } else if (t->retries >= DATA_TRIES) {
                tcp_send_rst(t);
                tcp_set_closed(t, ETIMEDOUT);
            } else {
                cc_on_loss(t, 1);
                /* retransmit from snd_una, skipping SACKed ranges (also
                 * probes a zero window) */
                t->snd_nxt = t->snd_una;
                if (t->fin_sent && !t->fin_acked) t->fin_sent = 0;
                ns->st.retransmits++;
                tcp_output(t, now, 1);
            }
            if (t->state != FL_TCP_CLOSED) {
                t->rto_ms = t->rto_ms * 2 > RTO_MAX ? RTO_MAX : t->rto_ms * 2;
                t->rto_deadline = now + t->rto_ms;
            }
        }
        /* zero window with data waiting and no timer: start probing */
        if (!t->rto_deadline && t->state != FL_TCP_CLOSED && t->snd_wnd == 0 &&
            (size_t)(t->snd_nxt - t->snd_una) < t->slen)
            t->rto_deadline = now + t->rto_ms;
        int dead = t->orphan && (t->state == FL_TCP_CLOSED || t->state == FL_TCP_TIME_WAIT ||
                                 now >= t->orphan_deadline ||
                                 (t->state == FL_TCP_FIN_WAIT_2 && t->peer_fin));
        if (dead) {
            if (t->state != FL_TCP_CLOSED && t->state != FL_TCP_TIME_WAIT) tcp_send_rst(t);
            *pp = t->next;
            tcp_free(t);
            continue;
        }
        pp = &t->next;
    }
}

long long fl_ns_next_deadline(const fl_ns *ns) {
    long long best = -1;
    for (int i = 0; i < FRAG_MAX; i++)
        if (ns->frags[i].used && (best < 0 || ns->frags[i].deadline < best)) best = ns->frags[i].deadline;
    for (const fl_ns_tcp *t = ns->conns; t; t = t->next) {
        long long d[3] = { t->rto_deadline, t->state == FL_TCP_TIME_WAIT ? t->tw_deadline : 0,
                           t->orphan ? t->orphan_deadline : 0 };
        for (int i = 0; i < 3; i++)
            if (d[i] > 0 && (best < 0 || d[i] < best)) best = d[i];
    }
    return best;
}

/* ------------------------------------------------------------ UDP */

int fl_ns_udp_send(fl_ns *ns, uint16_t sport, uint32_t dst, uint16_t dport, const uint8_t *d, size_t n) {
    if (n + 8 > 65515) return -1;
    uint8_t *seg = ns->obuf + 64;
    put16(seg, sport);
    put16(seg + 2, dport);
    put16(seg + 4, (uint16_t)(n + 8));
    put16(seg + 6, 0);
    if (n) memcpy(seg + 8, d, n);
    uint16_t c = fl_l4_checksum(ns->ip, dst, 17, seg, n + 8);
    put16(seg + 6, c ? c : 0xffff);
    emit_ip(ns, 17, dst, seg, n + 8);
    return 0;
}

int fl_ns_udp_send6(fl_ns *ns, uint16_t sport, const uint8_t dst[16], uint16_t dport, const uint8_t *d, size_t n) {
    if (!ns->has6 || !dst || n + 8 > 65535) return -1;
    uint8_t *seg = ns->obuf + 64;
    put16(seg, sport);
    put16(seg + 2, dport);
    put16(seg + 4, (uint16_t)(n + 8));
    put16(seg + 6, 0);
    if (n) memcpy(seg + 8, d, n);
    uint16_t c = fl_l4_checksum6(ns->ip6, dst, 17, seg, n + 8);
    put16(seg + 6, c ? c : 0xffff);
    emit_ip6(ns, 17, dst, seg, n + 8);
    return 0;
}
