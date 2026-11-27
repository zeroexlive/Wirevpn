/* fl_netstack.c - see fl_netstack.h */
#include "fl_netstack.h"
#include "fl_util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RCV_BUF   65535u          /* receive window (no window scaling) */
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
    uint16_t rport, lport;

    uint32_t iss, snd_una, snd_nxt, snd_max;
    uint32_t snd_wnd;
    uint32_t rcv_nxt;
    uint16_t mss;
    uint16_t adv_wnd;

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

struct fl_ns {
    uint32_t ip;
    int mtu;
    fl_ns_output_fn out;
    void *out_user;
    fl_ns_udp_fn udp_fn;
    void *udp_user;
    fl_ns_tcp *conns;
    uint16_t next_port;
    uint16_t ip_id;
    uint8_t *obuf;
    fl_ns_stats st;
};

/* ------------------------------------------------------------ helpers */

static int seq_lt(uint32_t a, uint32_t b) { return (int32_t)(a - b) < 0; }
static int seq_le(uint32_t a, uint32_t b) { return (int32_t)(a - b) <= 0; }
static int seq_gt(uint32_t a, uint32_t b) { return (int32_t)(a - b) > 0; }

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
    ns->obuf = malloc((size_t)mtu);
    if (!ns->obuf) { free(ns); return NULL; }
    ns->ip = local_ip;
    ns->mtu = mtu;
    ns->out = out;
    ns->out_user = out_user;
    uint8_t r[4];
    fl_random_bytes(r, sizeof r);
    ns->next_port = (uint16_t)(49152 + ((r[0] << 8 | r[1]) % 16000));
    ns->ip_id = (uint16_t)(r[2] << 8 | r[3]);
    return ns;
}

static void tcp_free(fl_ns_tcp *t) {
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
    free(ns->obuf);
    free(ns);
}

void fl_ns_set_udp_handler(fl_ns *ns, fl_ns_udp_fn fn, void *user) { ns->udp_fn = fn; ns->udp_user = user; }

void fl_ns_stats_get(const fl_ns *ns, fl_ns_stats *out) {
    *out = ns->st;
    uint64_t a = 0;
    for (fl_ns_tcp *t = ns->conns; t; t = t->next) if (!t->orphan) a++;
    out->tcp_active = a;
}

static void emit_ip(fl_ns *ns, uint8_t proto, uint32_t dst, const uint8_t *l4, size_t l4len) {
    size_t total = 20 + l4len;
    if (total > (size_t)ns->mtu) { ns->st.dropped++; return; }
    uint8_t *p = ns->obuf;
    p[0] = 0x45; p[1] = 0;
    put16(p + 2, (uint16_t)total);
    put16(p + 4, ns->ip_id++);
    put16(p + 6, 0x4000);              /* DF */
    p[8] = 64; p[9] = proto;
    put16(p + 10, 0);
    put32(p + 12, ns->ip);
    put32(p + 16, dst);
    put16(p + 10, fl_inet_checksum(p, 20, 0));
    if (l4 != p + 20) memmove(p + 20, l4, l4len);
    ns->st.pkts_out++;
    ns->st.bytes_out += total;
    if (ns->out) ns->out(ns->out_user, p, total);
}

/* ------------------------------------------------------------ TCP output */

static uint16_t rcv_window(const fl_ns_tcp *t) {
    size_t f = RCV_BUF - t->rlen;
    return (uint16_t)(f > 65535 ? 65535 : f);
}

static void tcp_send(fl_ns_tcp *t, uint32_t seq, uint8_t flags, const uint8_t *data, size_t len) {
    fl_ns *ns = t->ns;
    uint8_t *seg = ns->obuf + 20;
    size_t hl = (flags & F_SYN) ? 24 : 20;
    put16(seg, t->lport);
    put16(seg + 2, t->rport);
    put32(seg + 4, seq);
    put32(seg + 8, (flags & F_ACK) ? t->rcv_nxt : 0);
    seg[12] = (uint8_t)((hl / 4) << 4);
    seg[13] = flags;
    t->adv_wnd = (flags & F_RST) ? 0 : rcv_window(t);
    put16(seg + 14, t->adv_wnd);
    put16(seg + 16, 0);
    put16(seg + 18, 0);
    if (flags & F_SYN) {
        seg[20] = 2; seg[21] = 4;
        put16(seg + 22, (uint16_t)(ns->mtu - 40));
    }
    if (len) memcpy(seg + hl, data, len);
    put16(seg + 16, fl_l4_checksum(ns->ip, t->rip, 6, seg, hl + len));
    emit_ip(ns, 6, t->rip, seg, hl + len);
}

static void send_ack(fl_ns_tcp *t) { tcp_send(t, t->snd_nxt, F_ACK, NULL, 0); }

static void arm_rto(fl_ns_tcp *t, long long now) {
    if (!t->rto_deadline) t->rto_deadline = now + t->rto_ms;
}

/* send what the window allows; force_one: a zero-window probe / retransmit
 * that ignores a closed window for one segment */
static void tcp_output(fl_ns_tcp *t, long long now, int force_one) {
    if (t->state == FL_TCP_CLOSED || t->state == FL_TCP_SYN_SENT || t->state == FL_TCP_TIME_WAIT) return;
    int can_data = t->state == FL_TCP_ESTABLISHED || t->state == FL_TCP_CLOSE_WAIT ||
                   t->state == FL_TCP_FIN_WAIT_1 || t->state == FL_TCP_LAST_ACK || t->state == FL_TCP_CLOSING;
    if (!can_data) return;
    uint32_t wnd = t->snd_wnd;
    if (force_one && wnd == 0) wnd = 1;
    for (;;) {
        size_t off = (size_t)(t->snd_nxt - t->snd_una);
        if (off > t->slen) off = t->slen;   /* FIN already counted */
        uint32_t inflight = t->snd_nxt - t->snd_una;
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

fl_ns_tcp *fl_ns_tcp_connect(fl_ns *ns, uint32_t dst, uint16_t dport, long long now) {
    fl_ns_tcp *t = calloc(1, sizeof *t);
    if (!t) return NULL;
    t->sbuf = malloc(SND_BUF);
    t->rbuf = malloc(RCV_BUF);
    if (!t->sbuf || !t->rbuf) { tcp_free(t); return NULL; }
    t->ns = ns;
    t->rip = dst;
    t->rport = dport;
    /* pick a free local port */
    for (int tries = 0; tries < 16384; tries++) {
        uint16_t p = ns->next_port++;
        if (ns->next_port < 49152) ns->next_port = 49152;
        int used = 0;
        for (fl_ns_tcp *x = ns->conns; x; x = x->next)
            if (x->lport == p && x->rip == dst && x->rport == dport) { used = 1; break; }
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
    t->rto_ms = RTO_INIT;
    t->state = FL_TCP_SYN_SENT;
    t->next = ns->conns;
    ns->conns = t;
    ns->st.tcp_opened++;
    tcp_send(t, t->iss, F_SYN, NULL, 0);
    t->rto_deadline = now + t->rto_ms;
    return t;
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
    if (n && t->state != FL_TCP_CLOSED && t->state != FL_TCP_SYN_SENT && t->adv_wnd < t->mss * 2 &&
        rcv_window(t) >= (uint16_t)(t->mss * 2))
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

static void parse_mss(fl_ns_tcp *t, const uint8_t *opt, size_t n) {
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
        }
        i += l;
    }
    uint16_t cap = (uint16_t)(t->ns->mtu - 40);
    if (t->mss > cap) t->mss = cap;
}

static void rst_for(fl_ns *ns, uint32_t src, uint16_t sport, uint16_t dport, uint32_t seq, uint32_t ack,
                    uint8_t flags, size_t dlen) {
    /* RFC 793 reset generation for a segment with no connection */
    fl_ns_tcp tmp;
    memset(&tmp, 0, sizeof tmp);
    tmp.ns = ns;
    tmp.rip = src;
    tmp.rport = sport;
    tmp.lport = dport;
    if (flags & F_ACK) {
        tcp_send(&tmp, ack, F_RST, NULL, 0);
    } else {
        tmp.rcv_nxt = seq + (uint32_t)dlen + ((flags & F_SYN) ? 1u : 0u) + ((flags & F_FIN) ? 1u : 0u);
        tcp_send(&tmp, 0, F_RST | F_ACK, NULL, 0);
    }
}

static void tcp_input(fl_ns *ns, uint32_t src, const uint8_t *seg, size_t n, long long now) {
    if (n < 20) { ns->st.dropped++; return; }
    if (fl_l4_checksum(src, ns->ip, 6, seg, n) != 0) { ns->st.dropped++; return; }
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
        if (x->lport == dport && x->rport == sport && x->rip == src && x->state != FL_TCP_CLOSED) { t = x; break; }
    if (!t) {
        if (!(flags & F_RST)) rst_for(ns, src, sport, dport, seq, ack, flags, dlen);
        return;
    }

    if (t->state == FL_TCP_SYN_SENT) {
        if (flags & F_ACK) {
            if (ack != t->iss + 1) {
                if (!(flags & F_RST)) rst_for(ns, src, sport, dport, seq, ack, flags, dlen);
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
        t->snd_wnd = win;
        parse_mss(t, seg + 20, hl - 20);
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
        t->snd_una = ack;
        if (seq_lt(t->snd_nxt, t->snd_una)) t->snd_nxt = t->snd_una;
        t->retries = 0;
        t->dupacks = 0;
        t->rto_deadline = 0;
        if (t->snd_una != t->snd_max) arm_rto(t, now);
        t->snd_wnd = win;
    } else if (ack == t->snd_una) {
        if (dlen == 0 && !(flags & F_FIN) && t->snd_max != t->snd_una && win == t->snd_wnd) {
            if (++t->dupacks == 3) {   /* fast retransmit of the first unacked segment */
                size_t len = t->slen < t->mss ? t->slen : t->mss;
                if (len) {
                    tcp_send(t, t->snd_una, F_ACK | F_PSH, t->sbuf, len);
                    ns->st.retransmits++;
                    t->rtt_start = 0;
                }
            }
        }
        t->snd_wnd = win;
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
        if (seq != t->rcv_nxt) { send_ack(t); return; }   /* out of order: drop, re-ACK */
        size_t room = RCV_BUF - t->rlen;
        size_t take = dlen < room ? dlen : room;
        if (t->orphan) take = dlen;   /* nobody reads: accept and discard */
        for (size_t i = 0; i < take && !t->orphan; i++) t->rbuf[(t->rhead + t->rlen + i) % RCV_BUF] = data[i];
        if (!t->orphan) t->rlen += take;
        t->rcv_nxt += (uint32_t)take;
        if (fin && take == dlen) {
            t->rcv_nxt++;
            t->peer_fin = 1;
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

static void udp_input(fl_ns *ns, uint32_t src, const uint8_t *seg, size_t n) {
    if (n < 8) { ns->st.dropped++; return; }
    size_t ul = get16(seg + 4);
    if (ul < 8 || ul > n) { ns->st.dropped++; return; }
    if (get16(seg + 6) != 0 && fl_l4_checksum(src, ns->ip, 17, seg, ul) != 0) { ns->st.dropped++; return; }
    if (ns->udp_fn) ns->udp_fn(ns->udp_user, get16(seg + 2), src, get16(seg), seg + 8, ul - 8);
}

void fl_ns_input(fl_ns *ns, const uint8_t *p, size_t n, long long now) {
    ns->st.pkts_in++;
    ns->st.bytes_in += n;
    if (n < 20 || (p[0] >> 4) != 4) { ns->st.dropped++; return; }
    size_t ihl = (size_t)(p[0] & 15) * 4;
    size_t total = get16(p + 2);
    if (ihl < 20 || total < ihl || total > n) { ns->st.dropped++; return; }
    if (fl_inet_checksum(p, ihl, 0) != 0) { ns->st.dropped++; return; }
    uint16_t frag = get16(p + 6);
    if ((frag & 0x2000) || (frag & 0x1fff)) { ns->st.dropped++; return; }   /* no reassembly */
    uint32_t src = get32(p + 12), dst = get32(p + 16);
    if (dst != ns->ip) { ns->st.dropped++; return; }
    if (p[9] == 6) tcp_input(ns, src, p + ihl, total - ihl, now);
    else if (p[9] == 17) udp_input(ns, src, p + ihl, total - ihl);
}

void fl_ns_tick(fl_ns *ns, long long now) {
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
                /* go-back-N from snd_una (also probes a zero window) */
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
    if (n + 28 > (size_t)ns->mtu) return -1;
    uint8_t *seg = ns->obuf + 20;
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
