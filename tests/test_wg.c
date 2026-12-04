/* WireGuard layer: primitives, Noise handshake (known-answer vectors checked
 * by tests/ref/wg_ref.py, plus two C endpoints against each other), data
 * transport, replay protection, cookies, timers, TCP framing, transports
 * over socketpairs, and the data-plane device. No network, no root. */
#include "test.h"
#include "fl_crypto.h"
#include "fl_util.h"
#include "fl_wg_crypto.h"
#include "fl_wg_dev.h"
#include "fl_wg_noise.h"
#include "fl_wg_transport.h"

#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------ deterministic hooks */

typedef struct script_rng {
    uint8_t data[256];
    size_t len, pos;
} script_rng;

static void script_rand(void *u, uint8_t *out, size_t n) {
    script_rng *s = u;
    for (size_t i = 0; i < n; i++) out[i] = s->pos < s->len ? s->data[s->pos++] : (uint8_t)(0xEE ^ i);
}

static void script_set(script_rng *s, const uint8_t eph_seed_hash[32], uint32_t idx) {
    memcpy(s->data, eph_seed_hash, 32);
    s->data[32] = (uint8_t)idx; s->data[33] = (uint8_t)(idx >> 8);
    s->data[34] = (uint8_t)(idx >> 16); s->data[35] = (uint8_t)(idx >> 24);
    s->len = 36;
    s->pos = 0;
}

static void fixed_tai(void *u, uint8_t out[12]) { (void)u; fl_tai64n(1700000000ULL, 123456789u, out); }

static void clamp(uint8_t k[32]) { k[0] &= 248; k[31] = (uint8_t)((k[31] & 127) | 64); }

static void seeded_key(const char *label, uint8_t out[32]) {
    fl_sha256(label, strlen(label), out);
    clamp(out);
}

static void hexprint(const char *name, const uint8_t *p, size_t n) {
    char *h = malloc(2 * n + 1);
    fl_hex_encode(p, n, h);
    printf("%s=%s\n", name, h);
    free(h);
}

static const uint8_t TEST_PKT[20] = { 0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x40, 0x00, 0x40, 0x01,
                                      0x00, 0x00, 0x0a, 0x00, 0x00, 0x02, 0x0a, 0x00, 0x00, 0x01 };

typedef struct pair {
    fl_wg_peer i, r;
    script_rng ri, rr;
    uint8_t init[FL_WG_INITIATION_LEN], resp[FL_WG_RESPONSE_LEN];
} pair;

/* fixed keys from wg_ref.py */
static int pair_setup(pair *p, const char *ident, const uint8_t *psk_i, const uint8_t *psk_r) {
    uint8_t si[32], sr[32], ei[32], er[32], pi[32], pr[32];
    seeded_key("fl-initiator-static", si);
    seeded_key("fl-responder-static", sr);
    seeded_key("fl-initiator-ephemeral", ei);
    seeded_key("fl-responder-ephemeral", er);
    fl_x25519_public(si, pi);
    fl_x25519_public(sr, pr);
    memset(p, 0, sizeof *p);
    p->i.rand_fn = script_rand; p->i.rand_user = &p->ri; p->i.tai_fn = fixed_tai;
    p->r.rand_fn = script_rand; p->r.rand_user = &p->rr; p->r.tai_fn = fixed_tai;
    if (fl_wg_peer_init(&p->i, si, pr, psk_i, ident) || fl_wg_peer_init(&p->r, sr, pi, psk_r, ident)) return -1;
    script_set(&p->ri, ei, 0x11223344);
    script_set(&p->rr, er, 0x55667788);
    return 0;
}

/* returns 0 when the whole handshake ran */
static int pair_handshake(pair *p, const char *ident, const uint8_t *psk) {
    if (pair_setup(p, ident, psk, psk)) return -1;
    if (fl_wg_create_initiation(&p->i, 1000, p->init)) return -2;
    if (fl_wg_consume_initiation(&p->r, 1001, p->init, sizeof p->init)) return -3;
    if (fl_wg_create_response(&p->r, 1002, p->resp)) return -4;
    if (fl_wg_consume_response(&p->i, 1003, p->resp, sizeof p->resp)) return -5;
    return 0;
}

static void print_pair(const char *tag, const char *ident, const uint8_t *psk) {
    pair *p = calloc(1, sizeof *p);
    char name[64];
    if (pair_handshake(p, ident, psk)) { printf("%s_error=handshake\n", tag); free(p); return; }
    snprintf(name, sizeof name, "%s_init", tag); hexprint(name, p->init, sizeof p->init);
    snprintf(name, sizeof name, "%s_resp", tag); hexprint(name, p->resp, sizeof p->resp);
    snprintf(name, sizeof name, "%s_send_i", tag); hexprint(name, p->i.current.send_key, 32);
    snprintf(name, sizeof name, "%s_recv_i", tag); hexprint(name, p->i.current.recv_key, 32);
    uint8_t out[128];
    long n = fl_wg_encrypt(&p->i, 1004, TEST_PKT, sizeof TEST_PKT, out, sizeof out);
    snprintf(name, sizeof name, "%s_data0", tag); hexprint(name, out, n > 0 ? (size_t)n : 0);
    n = fl_wg_encrypt(&p->i, 1005, NULL, 0, out, sizeof out);
    snprintf(name, sizeof name, "%s_keep1", tag); hexprint(name, out, n > 0 ? (size_t)n : 0);

    if (!strcmp(tag, "v2")) {
        /* cookie reply for the initiation, then the re-sent initiation carries mac2 */
        uint8_t cookie[16], nonce[24], reply[FL_WG_COOKIE_LEN], init2[FL_WG_INITIATION_LEN];
        memset(cookie, 0x42, 16);
        for (int k = 0; k < 24; k++) nonce[k] = (uint8_t)k;
        fl_wg_create_cookie_reply(&p->r, p->init, sizeof p->init, 0x11223344, cookie, nonce, reply);
        snprintf(name, sizeof name, "%s_cookie_reply", tag); hexprint(name, reply, sizeof reply);
        /* fresh initiator so the index stream is identical */
        pair *q = calloc(1, sizeof *q);
        pair_handshake(q, ident, psk);   /* only for key setup */
        uint8_t si[32], ei[32];
        seeded_key("fl-initiator-static", si);
        seeded_key("fl-initiator-ephemeral", ei);
        fl_wg_peer a;
        memset(&a, 0, sizeof a);
        script_rng ra;
        a.rand_fn = script_rand; a.rand_user = &ra; a.tai_fn = fixed_tai;
        fl_wg_peer_init(&a, si, q->i.remote_pub, psk, ident);
        script_set(&ra, ei, 0x11223344);
        fl_wg_create_initiation(&a, 2000, init2);
        int crc = fl_wg_consume_cookie(&a, 2001, reply, sizeof reply);
        script_set(&ra, ei, 0x11223344);
        fl_wg_create_initiation(&a, 2002, init2);
        snprintf(name, sizeof name, "%s_init_mac2", tag);
        if (crc) printf("%s=cookie-rejected\n", name); else hexprint(name, init2, sizeof init2);
        fl_wg_peer_wipe(&a);
        free(q);
    }
    free(p);
}

void print_wg_vectors(void) {
    uint8_t k[32], pub[32];
    seeded_key("fl-initiator-static", k);
    fl_x25519_public(k, pub);
    hexprint("x25519_pub_initiator", pub, 32);
    uint8_t key[32], n16[16], hc[32];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
    fl_hex_decode("000000090000004a0000000031415927", n16, 16);
    fl_hchacha20(key, n16, hc);
    hexprint("hchacha20", hc, 32);
    uint8_t n24[24], ct[64];
    for (int i = 0; i < 24; i++) n24[i] = (uint8_t)(100 + i);
    const char *msg = "corplink-c xchacha test";
    fl_xaead_seal(key, n24, (const uint8_t *)msg, strlen(msg), (const uint8_t *)"ad", 2, ct);
    hexprint("xaead", ct, strlen(msg) + 16);
    uint8_t psk[32];
    memset(psk, 0xA5, 32);
    print_pair("v2", FL_WG_ID_CORPLINK, NULL);
    print_pair("stock_psk", FL_WG_ID_STOCK, psk);
}

/* ------------------------------------------------------------ suite: wg */

void suite_wg(void) {
    /* identifiers (SPEC_VPN §1.2) */
    CHECK_STR(fl_wg_identifier_for("v2"), "CorpLink v1 vpn@feilian-----------");
    CHECK_INT(strlen(FL_WG_ID_CORPLINK), 34);
    CHECK_STR(fl_wg_identifier_for(""), FL_WG_ID_STOCK);
    CHECK_STR(fl_wg_identifier_for(NULL), FL_WG_ID_STOCK);
    CHECK_STR(fl_wg_identifier_for("v1"), FL_WG_ID_STOCK);

    /* primitives: X25519 agreement, AEAD round trip + tamper, published HChaCha20 vector */
    uint8_t a[32], ap[32], b[32], bp[32], s1[32], s2[32];
    CHECK_INT(fl_x25519_keygen(a, ap), 0);
    CHECK_INT(fl_x25519_keygen(b, bp), 0);
    CHECK_INT(fl_x25519_shared(a, bp, s1), 0);
    CHECK_INT(fl_x25519_shared(b, ap, s2), 0);
    CHECK(!memcmp(s1, s2, 32));
    uint8_t zero[32] = {0};
    CHECK_INT(fl_x25519_shared(a, zero, s1), -1);          /* low-order point rejected */
    uint8_t ct[64], pt[64];
    CHECK_INT(fl_aead_seal(s2, 7, (const uint8_t *)"hello", 5, (const uint8_t *)"x", 1, ct), 0);
    CHECK_INT(fl_aead_open(s2, 7, ct, 21, (const uint8_t *)"x", 1, pt), 0);
    CHECK(!memcmp(pt, "hello", 5));
    ct[3] ^= 1;
    CHECK_INT(fl_aead_open(s2, 7, ct, 21, (const uint8_t *)"x", 1, pt), -1);
    uint8_t key[32], n16[16], hc[32], want[32];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
    fl_hex_decode("000000090000004a0000000031415927", n16, 16);
    fl_hex_decode("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc", want, 32);
    CHECK_INT(fl_hchacha20(key, n16, hc), 0);
    CHECK(!memcmp(hc, want, 32));   /* draft-irtf-cfrg-xchacha §2.2.1 */
    uint8_t n24[24] = {1, 2, 3};
    CHECK_INT(fl_xaead_seal(key, n24, (const uint8_t *)"abc", 3, NULL, 0, ct), 0);
    CHECK_INT(fl_xaead_open(key, n24, ct, 19, NULL, 0, pt), 0);
    CHECK(!memcmp(pt, "abc", 3));
    uint8_t tai[12];
    fl_tai64n(0, 0, tai);
    CHECK_INT(tai[0], 0x40);
    CHECK_INT(tai[7], 0x0a);

    /* full handshake between two C endpoints, both identifiers, with/without PSK */
    uint8_t psk[32];
    memset(psk, 0xA5, 32);
    pair *p = calloc(1, sizeof *p);
    CHECK_INT(pair_handshake(p, FL_WG_ID_CORPLINK, NULL), 0);
    CHECK(!memcmp(p->i.current.send_key, p->r.next.recv_key, 32));
    CHECK(!memcmp(p->i.current.recv_key, p->r.next.send_key, 32));
    CHECK_INT(fl_wg_msg_type(p->init, sizeof p->init), FL_WG_MSG_INITIATION);
    CHECK_INT(fl_wg_msg_type(p->resp, sizeof p->resp), FL_WG_MSG_RESPONSE);
    /* data both ways; the responder promotes `next` on the first packet */
    uint8_t msg[256], out[256];
    long n = fl_wg_encrypt(&p->i, 1100, TEST_PKT, sizeof TEST_PKT, msg, sizeof msg);
    CHECK_INT(n, 16 + 32 + 16);
    CHECK_INT(fl_wg_can_send(&p->r, 1100), 0);
    long d = fl_wg_decrypt(&p->r, 1101, msg, (size_t)n, out, sizeof out);
    CHECK_INT(d, 32);
    CHECK_INT(fl_wg_ip_len(out, (size_t)d), 20);
    CHECK(!memcmp(out, TEST_PKT, 20));
    CHECK_INT(fl_wg_can_send(&p->r, 1101), 1);
    CHECK_INT(fl_wg_decrypt(&p->r, 1102, msg, (size_t)n, out, sizeof out), -1);   /* replay */
    long n2 = fl_wg_encrypt(&p->r, 1103, TEST_PKT, sizeof TEST_PKT, msg, sizeof msg);
    CHECK(n2 > 0);
    CHECK_INT(fl_wg_decrypt(&p->i, 1104, msg, (size_t)n2, out, sizeof out), 32);
    msg[20] ^= 0x80;
    CHECK_INT(fl_wg_decrypt(&p->i, 1105, msg, (size_t)n2, out, sizeof out), -1);  /* tampered */
    /* keepalive */
    n = fl_wg_encrypt(&p->i, 1106, NULL, 0, msg, sizeof msg);
    CHECK_INT(n, 32);
    CHECK_INT(fl_wg_decrypt(&p->r, 1107, msg, (size_t)n, out, sizeof out), 0);
    /* a replayed initiation (same timestamp) is rejected */
    CHECK_INT(fl_wg_consume_initiation(&p->r, 1108, p->init, sizeof p->init), -1);
    /* corrupted mac1 is rejected */
    pair *q = calloc(1, sizeof *q);
    CHECK_INT(pair_handshake(q, FL_WG_ID_CORPLINK, NULL), 0);
    fl_wg_peer r2 = q->r;
    memset(r2.last_timestamp, 0, 12);
    q->init[120] ^= 1;
    CHECK_INT(fl_wg_consume_initiation(&r2, 1, q->init, sizeof q->init), -1);
    free(q);
    /* identifier mismatch: a stock responder cannot read a CorpLink initiation */
    q = calloc(1, sizeof *q);
    CHECK_INT(pair_handshake(q, FL_WG_ID_CORPLINK, NULL), 0);
    fl_wg_peer stock;
    memset(&stock, 0, sizeof stock);
    fl_wg_peer_init(&stock, q->r.local_priv, q->r.remote_pub, NULL, FL_WG_ID_STOCK);
    CHECK_INT(fl_wg_consume_initiation(&stock, 1, q->init, sizeof q->init), -1);
    fl_wg_peer_wipe(&stock);
    free(q);
    /* PSK mismatch fails at the response */
    q = calloc(1, sizeof *q);
    uint8_t psk2[32];
    memset(psk2, 0x5A, 32);
    CHECK_INT(pair_setup(q, FL_WG_ID_STOCK, psk, psk2), 0);
    CHECK_INT(fl_wg_create_initiation(&q->i, 5000, q->init), 0);
    CHECK_INT(fl_wg_consume_initiation(&q->r, 5001, q->init, sizeof q->init), 0);
    CHECK_INT(fl_wg_create_response(&q->r, 5002, q->resp), 0);
    CHECK_INT(fl_wg_consume_response(&q->i, 5003, q->resp, sizeof q->resp), -1);
    free(q);

    /* timers */
    fl_wg_peer *t = &p->i;
    CHECK_INT(fl_wg_timers(t, 1106, 1) & FL_WG_ACT_SEND_INITIATION, 0);
    CHECK(fl_wg_timers(t, 1106 + FL_WG_PERSISTENT_KEEPALIVE + 1, 1) & FL_WG_ACT_SEND_KEEPALIVE);
    CHECK(fl_wg_timers(t, 1003 + FL_WG_REKEY_AFTER_TIME + 1, 1) & FL_WG_ACT_SEND_INITIATION);
    CHECK_INT(fl_wg_can_send(t, 1003 + FL_WG_REJECT_AFTER_TIME + 1), 0);
    fl_wg_peer fresh;
    memset(&fresh, 0, sizeof fresh);
    fl_wg_peer_init(&fresh, p->i.local_priv, p->i.remote_pub, NULL, NULL);
    CHECK(fl_wg_timers(&fresh, 10, 1) & FL_WG_ACT_SEND_INITIATION);
    uint8_t ib[FL_WG_INITIATION_LEN];
    fl_wg_create_initiation(&fresh, 10, ib);
    CHECK_INT(fl_wg_timers(&fresh, 100, 1), 0);
    CHECK(fl_wg_timers(&fresh, 10 + FL_WG_REKEY_TIMEOUT, 1) & FL_WG_ACT_SEND_INITIATION);
    CHECK(fl_wg_timers(&fresh, 10 + FL_WG_REKEY_ATTEMPT_TIME, 1) & FL_WG_ACT_HANDSHAKE_GAVE_UP);
    fl_wg_peer_wipe(&fresh);
    free(p);

    /* detect ping (§1.6) */
    uint8_t ping[24];
    fl_wg_detect_ping(7, 1700000000ULL, 5, ping);
    CHECK_INT(ping[0], 0x81);
    CHECK_INT(ping[6], 0x0d);
    int dt = 0;
    uint32_t seq = 0;
    CHECK_INT(fl_wg_detect_parse(ping, 24, &dt, &seq), 1);
    CHECK_INT(seq, 7);
    CHECK_INT(fl_wg_detect_parse(ping, 20, &dt, &seq), -1);
    CHECK_INT(fl_wg_msg_type(ping, 24), FL_WG_MSG_DETECT);

    /* detect tracker: RTT, loss on supersede, unmatched replies */
    fl_wg_detect_tracker tr;
    fl_wg_detect_tracker_init(&tr, 100);
    CHECK_INT(fl_wg_detect_tracker_avg_rtt_ms(&tr), -1);
    CHECK_INT(fl_wg_detect_tracker_ping(&tr, 1000, 1700000000ULL, 0, ping), 100);
    CHECK_INT(fl_wg_detect_tracker_consume(&tr, ping, 24, 1040), 1);
    CHECK_INT(tr.last_rtt_ms, 40);
    CHECK_INT(fl_wg_detect_tracker_consume(&tr, ping, 24, 1050), -1);   /* duplicate */
    fl_wg_detect_tracker_ping(&tr, 2000, 1700000000ULL, 0, ping);        /* seq 101, never answered */
    fl_wg_detect_tracker_ping(&tr, 3000, 1700000000ULL, 0, ping);        /* seq 102 supersedes */
    CHECK_INT(tr.lost, 1);
    CHECK_INT(fl_wg_detect_tracker_consume(&tr, ping, 24, 3060), 1);
    CHECK_INT(fl_wg_detect_tracker_avg_rtt_ms(&tr), 50);
    CHECK_INT(tr.min_rtt_ms, 40);
    CHECK_INT(tr.max_rtt_ms, 60);

    /* ranking: live before silent, then loss, then RTT */
    fl_wg_detect_tracker cand[4];
    for (int i = 0; i < 4; i++) fl_wg_detect_tracker_init(&cand[i], 1);
    cand[0].sent = 4; cand[0].received = 4; cand[0].rtt_sum_ms = 400;   /* 100 ms, no loss */
    cand[1].sent = 4; cand[1].received = 3; cand[1].lost = 1; cand[1].rtt_sum_ms = 30;
    cand[2].sent = 4; cand[2].received = 0; cand[2].lost = 4;            /* silent */
    cand[3].sent = 4; cand[3].received = 4; cand[3].rtt_sum_ms = 80;    /* 20 ms, no loss */
    int order[4];
    fl_wg_detect_rank(cand, 4, order);
    CHECK_INT(order[0], 3);
    CHECK_INT(order[1], 0);
    CHECK_INT(order[2], 1);
    CHECK_INT(order[3], 2);
}

/* ------------------------------------------------------------ suite: framing */

void suite_framing(void) {
    uint8_t out[70000], got[70000];
    const uint8_t pl[5] = { 1, 2, 3, 4, 5 };
    CHECK_INT(fl_wg_frame_encode(pl, 5, out, sizeof out), 9);
    CHECK_INT(out[0], 5); CHECK_INT(out[1], 0); CHECK_INT(out[2], 0); CHECK_INT(out[3], 0);   /* LE u32 */
    CHECK(!memcmp(out + 4, pl, 5));
    CHECK_INT(fl_wg_frame_encode(pl, 0, out, sizeof out), -1);
    static uint8_t big[65536];
    CHECK_INT(fl_wg_frame_encode(big, 65535, out, sizeof out), 65539);
    CHECK_INT(out[0], 0xff); CHECK_INT(out[1], 0xff); CHECK_INT(out[2], 0);
    CHECK_INT(fl_wg_frame_encode(big, 65536, out, sizeof out), -1);
    uint8_t le[4] = { 0x34, 0x12, 0, 0 };   /* 0x1234 = 4660 */
    fl_wg_framer *f = calloc(1, sizeof *f);
    /* byte-at-a-time reassembly of two frames */
    uint8_t stream[64];
    size_t sl = 0;
    sl += (size_t)fl_wg_frame_encode(pl, 5, stream, sizeof stream);
    sl += (size_t)fl_wg_frame_encode((const uint8_t *)"abc", 3, stream + sl, sizeof stream - sl);
    int frames = 0;
    for (size_t i = 0; i < sl; i++) {
        CHECK_INT(fl_wg_framer_push(f, stream + i, 1), 0);
        long r = fl_wg_framer_pop(f, got, sizeof got);
        if (r > 0) {
            frames++;
            if (frames == 1) { CHECK_INT(r, 5); CHECK(!memcmp(got, pl, 5)); }
            if (frames == 2) { CHECK_INT(r, 3); CHECK(!memcmp(got, "abc", 3)); }
        } else CHECK_INT(r, 0);
    }
    CHECK_INT(frames, 2);
    /* header split, length read little-endian */
    fl_wg_framer_reset(f);
    fl_wg_framer_push(f, le, 2);
    CHECK_INT(fl_wg_framer_pop(f, got, sizeof got), 0);
    fl_wg_framer_push(f, le + 2, 2);
    CHECK_INT(fl_wg_framer_pop(f, got, sizeof got), 0);   /* needs 4660 payload bytes */
    fl_wg_framer_push(f, big, 4660);
    CHECK_INT(fl_wg_framer_pop(f, got, sizeof got), 4660);
    /* zero length and oversized lengths break the stream */
    fl_wg_framer_reset(f);
    uint8_t zero_len[4] = { 0, 0, 0, 0 };
    fl_wg_framer_push(f, zero_len, 4);
    CHECK_INT(fl_wg_framer_pop(f, got, sizeof got), -1);
    CHECK_INT(fl_wg_framer_push(f, pl, 1), -1);
    fl_wg_framer_reset(f);
    uint8_t huge[4] = { 0, 0, 1, 0 };   /* 65536 */
    fl_wg_framer_push(f, huge, 4);
    CHECK_INT(fl_wg_framer_pop(f, got, sizeof got), -1);
    free(f);

    /* the framed fd transport over a stream socketpair, and the datagram one */
    int sv[2];
    CHECK_INT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    fl_wg_transport *ta = fl_wg_fd_transport(sv[0], 1), *tb = fl_wg_fd_transport(sv[1], 1);
    CHECK_INT(ta->send(ta, pl, 5), 0);
    CHECK_INT(ta->send(ta, (const uint8_t *)"xyz", 3), 0);
    CHECK_INT(ta->tx_bytes, 5 + 4 + 3 + 4);
    struct pollfd pf = { tb->pollfd(tb), POLLIN, 0 };
    poll(&pf, 1, 1000);
    CHECK_INT(tb->recv(tb, got, sizeof got), 5);
    CHECK_INT(tb->recv(tb, got, sizeof got), 3);   /* second frame already buffered */
    CHECK(!memcmp(got, "xyz", 3));
    CHECK_INT(tb->recv(tb, got, sizeof got), 0);
    /* raw bytes with a bad length kill the stream */
    CHECK_INT((int)write(sv[0], zero_len, 4), 4);
    poll(&pf, 1, 1000);
    CHECK_INT(tb->recv(tb, got, sizeof got), -1);
    CHECK_INT(tb->pollfd(tb), -1);
    fl_wg_transport_destroy(ta);
    fl_wg_transport_destroy(tb);
    CHECK_INT(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv), 0);
    ta = fl_wg_fd_transport(sv[0], 0);
    tb = fl_wg_fd_transport(sv[1], 0);
    CHECK_INT(ta->send(ta, pl, 5), 0);
    pf.fd = tb->pollfd(tb);
    poll(&pf, 1, 1000);
    CHECK_INT(tb->recv(tb, got, sizeof got), 5);
    CHECK_INT(tb->recv(tb, got, sizeof got), 0);
    fl_wg_transport_destroy(ta);
    fl_wg_transport_destroy(tb);
}

/* ------------------------------------------------------------ suite: wgdev */

/* A test responder ("gateway") on the far side of a transport. */
typedef struct gw_side {
    fl_wg_peer peer;
    fl_wg_transport *tr;
    int echo;   /* echo decrypted IP packets back */
    int handshakes, data_in;
} gw_side;

static void gw_poll(gw_side *g, int ms) {
    uint8_t buf[70000], out[70000];
    long long end = fl_mono_ms() + ms;
    while (fl_mono_ms() < end) {
        struct pollfd pf = { g->tr->pollfd(g->tr), POLLIN, 0 };
        if (pf.fd >= 0) poll(&pf, 1, 20);
        long n;
        while ((n = g->tr->recv(g->tr, buf, sizeof buf)) > 0) {
            long long now = fl_mono_ms();
            int ty = fl_wg_msg_type(buf, (size_t)n);
            if (ty == FL_WG_MSG_DETECT) {
                g->tr->send(g->tr, buf, (size_t)n);   /* echo the detect ping back */
            } else if (ty == FL_WG_MSG_INITIATION) {
                uint8_t r[FL_WG_RESPONSE_LEN];
                if (fl_wg_consume_initiation(&g->peer, now, buf, (size_t)n) == 0 &&
                    fl_wg_create_response(&g->peer, now, r) == 0) {
                    g->tr->send(g->tr, r, sizeof r);
                    g->handshakes++;
                }
            } else if (ty == FL_WG_MSG_DATA) {
                long d = fl_wg_decrypt(&g->peer, now, buf, (size_t)n, out, sizeof out);
                size_t ip = d > 0 ? fl_wg_ip_len(out, (size_t)d) : 0;
                if (ip) {
                    g->data_in++;
                    if (g->echo) {
                        uint8_t enc[70000];
                        long e = fl_wg_encrypt(&g->peer, now, out, ip, enc, sizeof enc);
                        if (e > 0) g->tr->send(g->tr, enc, (size_t)e);
                    }
                }
            }
        }
    }
}

static int dev_roundtrip(fl_wg_proto proto, int stream) {
    int fails_before = t_fail;
    uint8_t ci[32], cp[32], gi[32], gp[32];
    fl_x25519_keygen(ci, cp);
    fl_x25519_keygen(gi, gp);
    int tun[2], wire[2], dead[2] = { -1, -1 };
    socketpair(AF_UNIX, SOCK_DGRAM, 0, tun);
    socketpair(AF_UNIX, stream ? SOCK_STREAM : SOCK_DGRAM, 0, wire);
    gw_side g;
    memset(&g, 0, sizeof g);
    fl_wg_peer_init(&g.peer, gi, cp, NULL, FL_WG_ID_CORPLINK);
    g.tr = fl_wg_fd_transport(wire[1], stream);
    g.echo = 1;
    fl_wg_peer client;
    memset(&client, 0, sizeof client);
    fl_wg_peer_init(&client, ci, gp, NULL, FL_WG_ID_CORPLINK);
    fl_wg_transport *udp = NULL, *tcp = NULL;
    if (proto == FL_WG_PROTO_AUTO) {
        /* UDP goes nowhere (nobody reads it); TCP reaches the gateway */
        socketpair(AF_UNIX, SOCK_DGRAM, 0, dead);
        udp = fl_wg_fd_transport(dead[0], 0);
        tcp = fl_wg_fd_transport(wire[0], 1);
    } else if (stream) tcp = fl_wg_fd_transport(wire[0], 1);
    else udp = fl_wg_fd_transport(wire[0], 0);
    fl_wg_dev *d = calloc(1, sizeof *d);
    CHECK_INT(fl_wg_dev_start(d, &client, tun[0], udp, tcp, proto), 0);
    int wait_ms = proto == FL_WG_PROTO_AUTO ? 8000 : 2000;
    long long end = fl_mono_ms() + wait_ms;
    while (fl_mono_ms() < end && !g.handshakes) gw_poll(&g, 50);
    CHECK_INT(fl_wg_dev_wait_handshake(d, 2000), 1);
    /* an IP packet into the TUN comes back out of it via the gateway echo */
    CHECK_INT((int)write(tun[1], TEST_PKT, sizeof TEST_PKT), (int)sizeof TEST_PKT);
    gw_poll(&g, 300);
    uint8_t back[256];
    struct pollfd pf = { tun[1], POLLIN, 0 };
    CHECK(poll(&pf, 1, 2000) == 1);
    CHECK_INT((int)read(tun[1], back, sizeof back), 20);
    CHECK(!memcmp(back, TEST_PKT, 20));
    fl_wg_stats st;
    fl_wg_dev_stats(d, &st);
    CHECK_INT(st.handshake_ok, 1);
    CHECK_INT(st.tx_bytes, 20);
    CHECK_INT(st.rx_bytes, 20);
    CHECK_INT(st.tx_packets, 1);
    CHECK_INT(st.using_tcp, proto == FL_WG_PROTO_UDP ? 0 : 1);
    if (proto == FL_WG_PROTO_AUTO) CHECK(st.proto_switches >= 1);
    CHECK(st.wire_tx > 148);
    /* 0x81 detect ping through the device, echoed by the gateway */
    CHECK_INT(fl_wg_dev_send_detect_ping(d), 0);
    gw_poll(&g, 300);
    fl_wg_dev_stats(d, &st);
    CHECK_INT(st.detect_sent, 1);
    CHECK_INT(st.detect_received, 1);
    CHECK(st.detect_last_rtt_ms >= 0);
    fl_wg_dev_stop(d);
    free(d);
    fl_wg_transport_destroy(g.tr);
    fl_wg_peer_wipe(&g.peer);
    close(tun[0]); close(tun[1]);
    if (dead[1] >= 0) close(dead[1]);
    return t_fail == fails_before ? 0 : -1;
}

void suite_wgdev(void) {
    CHECK_INT(dev_roundtrip(FL_WG_PROTO_UDP, 0), 0);
    CHECK_INT(dev_roundtrip(FL_WG_PROTO_TCP, 1), 0);
    CHECK_INT(dev_roundtrip(FL_WG_PROTO_AUTO, 1), 0);   /* UDP silent -> switches to TCP after 5 s */
}
