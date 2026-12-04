/* fl_wg_noise.c - see fl_wg_noise.h. Written from the public WireGuard
 * protocol description (Noise IKpsk2) and SPEC_VPN.md §1. */
#include "fl_wg_noise.h"
#include "fl_wg_crypto.h"
#include "fl_util.h"

#include <string.h>

static const char CONSTRUCTION[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const char LABEL_MAC1[] = "mac1----";
static const char LABEL_COOKIE[] = "cookie--";

/* ------------------------------------------------------------ byte helpers */

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void put64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static uint64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

/* ------------------------------------------------------------ Noise helpers */

static int mix_hash(uint8_t h[32], const void *data, size_t n) { return fl_blake2s(h, 32, data, n, h); }

/* KDF_n(C, input): T0 = HMAC(C, input); T1 = HMAC(T0, 1); Ti = HMAC(T0, T(i-1) || i) */
static int kdf(const uint8_t c[32], const void *input, size_t n, uint8_t *t1, uint8_t *t2, uint8_t *t3) {
    uint8_t t0[32], tmp[33], a[32], b[32];
    int rc = -1;
    if (fl_hmac_blake2s(c, 32, input, n, t0)) goto out;
    tmp[0] = 1;
    if (fl_hmac_blake2s(t0, 32, tmp, 1, a)) goto out;
    if (t2) {
        memcpy(tmp, a, 32); tmp[32] = 2;
        if (fl_hmac_blake2s(t0, 32, tmp, 33, b)) goto out;
    }
    if (t3) {
        memcpy(tmp, b, 32); tmp[32] = 3;
        if (fl_hmac_blake2s(t0, 32, tmp, 33, t3)) goto out;
    }
    if (t2) memcpy(t2, b, 32);
    memcpy(t1, a, 32);
    rc = 0;
out:
    fl_secure_zero(t0, sizeof t0); fl_secure_zero(tmp, sizeof tmp);
    fl_secure_zero(a, sizeof a); fl_secure_zero(b, sizeof b);
    return rc;
}

/* C = KDF1(C, dh(priv, pub)) / (C, k) = KDF2(C, dh(priv, pub)) */
static int mix_dh(uint8_t c[32], uint8_t *k, const uint8_t priv[32], const uint8_t pub[32]) {
    uint8_t ss[32];
    if (fl_x25519_shared(priv, pub, ss)) return -1;
    int rc = k ? kdf(c, ss, 32, c, k, NULL) : kdf(c, ss, 32, c, NULL, NULL);
    fl_secure_zero(ss, sizeof ss);
    return rc;
}

static void rnd(fl_wg_peer *p, uint8_t *out, size_t n) {
    if (p->rand_fn) p->rand_fn(p->rand_user, out, n);
    else fl_random_bytes(out, n);
}

static uint32_t new_index(fl_wg_peer *p) {
    uint8_t b[4];
    uint32_t v;
    do { rnd(p, b, 4); v = get32(b); }
    while (v == 0 || v == p->current.local_index || v == p->previous.local_index || v == p->next.local_index);
    return v;
}

static int gen_ephemeral(fl_wg_peer *p) {
    rnd(p, p->hs_eph_priv, 32);
    p->hs_eph_priv[0] &= 248;
    p->hs_eph_priv[31] = (uint8_t)((p->hs_eph_priv[31] & 127) | 64);
    return fl_x25519_public(p->hs_eph_priv, p->hs_eph_pub);
}

/* initial chain key / hash for a responder static key */
static int initial_state(const char *identifier, const uint8_t responder_pub[32], uint8_t c[32], uint8_t h[32]) {
    if (fl_blake2s(CONSTRUCTION, strlen(CONSTRUCTION), NULL, 0, c)) return -1;
    if (fl_blake2s(c, 32, identifier, strlen(identifier), h)) return -1;
    return mix_hash(h, responder_pub, 32);
}

const char *fl_wg_identifier_for(const char *protocol_version) {
    return (protocol_version && !strcmp(protocol_version, "v2")) ? FL_WG_ID_CORPLINK : FL_WG_ID_STOCK;
}

int fl_wg_peer_init(fl_wg_peer *p, const uint8_t local_priv[32], const uint8_t remote_pub[32],
                    const uint8_t *psk, const char *identifier) {
    fl_wg_rand_fn rf = p->rand_fn; void *ru = p->rand_user;
    fl_wg_tai_fn tf = p->tai_fn; void *tu = p->tai_user;
    memset(p, 0, sizeof *p);
    p->rand_fn = rf; p->rand_user = ru; p->tai_fn = tf; p->tai_user = tu;
    memcpy(p->local_priv, local_priv, 32);
    if (fl_x25519_public(local_priv, p->local_pub)) return -1;
    memcpy(p->remote_pub, remote_pub, 32);
    if (psk) memcpy(p->psk, psk, 32);
    fl_strlcpy(p->identifier, identifier ? identifier : FL_WG_ID_CORPLINK, sizeof p->identifier);
    if (initial_state(p->identifier, p->remote_pub, p->chain_r, p->hash_r)) return -1;
    if (initial_state(p->identifier, p->local_pub, p->chain_l, p->hash_l)) return -1;
    if (fl_blake2s(LABEL_MAC1, 8, p->remote_pub, 32, p->mac1_key_r)) return -1;
    if (fl_blake2s(LABEL_COOKIE, 8, p->remote_pub, 32, p->cookie_key_r)) return -1;
    if (fl_blake2s(LABEL_MAC1, 8, p->local_pub, 32, p->mac1_key_l)) return -1;
    if (fl_blake2s(LABEL_COOKIE, 8, p->local_pub, 32, p->cookie_key_l)) return -1;
    p->persistent_keepalive_ms = FL_WG_PERSISTENT_KEEPALIVE;
    return 0;
}

void fl_wg_peer_wipe(fl_wg_peer *p) { fl_secure_zero(p, sizeof *p); }

int fl_wg_msg_type(const uint8_t *m, size_t n) {
    if (!m || n < 4) return 0;
    if (m[0] == FL_WG_MSG_DETECT) return FL_WG_MSG_DETECT;
    if (m[1] || m[2] || m[3]) return 0;
    switch (m[0]) {
    case FL_WG_MSG_INITIATION: return n == FL_WG_INITIATION_LEN ? m[0] : 0;
    case FL_WG_MSG_RESPONSE:   return n == FL_WG_RESPONSE_LEN ? m[0] : 0;
    case FL_WG_MSG_COOKIE:     return n == FL_WG_COOKIE_LEN ? m[0] : 0;
    case FL_WG_MSG_DATA:       return n >= FL_WG_DATA_MIN_LEN ? m[0] : 0;
    default: return 0;
    }
}

/* mac1 (and mac2 when a fresh cookie is held) over a handshake message of length n */
static int add_macs(fl_wg_peer *p, long long now_ms, uint8_t *m, size_t n) {
    uint8_t *mac1 = m + n - 32, *mac2 = m + n - 16;
    if (fl_blake2s_mac16(p->mac1_key_r, 32, m, n - 32, mac1)) return -1;
    memcpy(p->last_mac1, mac1, 16);
    p->last_mac1_valid = 1;
    if (p->cookie_valid && now_ms - p->cookie_ms < FL_WG_COOKIE_LIFETIME) {
        if (fl_blake2s_mac16(p->cookie, 16, m, n - 16, mac2)) return -1;
    } else {
        memset(mac2, 0, 16);
    }
    return 0;
}

static int check_mac1(const fl_wg_peer *p, const uint8_t *m, size_t n) {
    uint8_t mac[16];
    if (fl_blake2s_mac16(p->mac1_key_l, 32, m, n - 32, mac)) return -1;
    return fl_ct_eq(mac, m + n - 32, 16) ? 0 : -1;
}

/* ------------------------------------------------------------ initiation */

int fl_wg_create_initiation(fl_wg_peer *p, long long now_ms, uint8_t out[FL_WG_INITIATION_LEN]) {
    uint8_t k[32], ts[12];
    int rc = -1;
    memset(out, 0, FL_WG_INITIATION_LEN);
    memcpy(p->hs_chain, p->chain_r, 32);
    memcpy(p->hs_hash, p->hash_r, 32);
    if (gen_ephemeral(p)) goto out;
    p->hs_local_index = new_index(p);

    out[0] = FL_WG_MSG_INITIATION;
    put32(out + 4, p->hs_local_index);
    memcpy(out + 8, p->hs_eph_pub, 32);
    /* C = KDF1(C, E_pub); H = HASH(H || E_pub) */
    if (kdf(p->hs_chain, p->hs_eph_pub, 32, p->hs_chain, NULL, NULL)) goto out;
    if (mix_hash(p->hs_hash, p->hs_eph_pub, 32)) goto out;
    /* (C, k) = KDF2(C, DH(E_priv, S_pub_r)); static = AEAD(k, 0, S_pub_i, H) */
    if (mix_dh(p->hs_chain, k, p->hs_eph_priv, p->remote_pub)) goto out;
    if (fl_aead_seal(k, 0, p->local_pub, 32, p->hs_hash, 32, out + 40)) goto out;
    if (mix_hash(p->hs_hash, out + 40, 48)) goto out;
    /* (C, k) = KDF2(C, DH(S_priv_i, S_pub_r)); timestamp = AEAD(k, 0, TAI64N, H) */
    if (mix_dh(p->hs_chain, k, p->local_priv, p->remote_pub)) goto out;
    if (p->tai_fn) p->tai_fn(p->tai_user, ts); else fl_tai64n_now(ts);
    if (fl_aead_seal(k, 0, ts, 12, p->hs_hash, 32, out + 88)) goto out;
    if (mix_hash(p->hs_hash, out + 88, 28)) goto out;
    if (add_macs(p, now_ms, out, FL_WG_INITIATION_LEN)) goto out;

    if (p->hs != FL_WG_HS_INIT_SENT || !p->hs_started_ms) p->hs_started_ms = now_ms ? now_ms : 1;
    p->hs = FL_WG_HS_INIT_SENT;
    p->hs_last_sent_ms = now_ms ? now_ms : 1;
    rc = 0;
out:
    fl_secure_zero(k, sizeof k);
    if (rc) p->hs = FL_WG_HS_NONE;
    return rc;
}

int fl_wg_consume_initiation(fl_wg_peer *p, long long now_ms, const uint8_t *m, size_t n) {
    uint8_t c[32], h[32], k[32], spub[32], ts[12];
    int rc = -1;
    if (fl_wg_msg_type(m, n) != FL_WG_MSG_INITIATION || check_mac1(p, m, n)) return -1;
    memcpy(c, p->chain_l, 32);
    memcpy(h, p->hash_l, 32);
    const uint8_t *eph = m + 8;
    if (kdf(c, eph, 32, c, NULL, NULL)) goto out;
    if (mix_hash(h, eph, 32)) goto out;
    if (mix_dh(c, k, p->local_priv, eph)) goto out;
    if (fl_aead_open(k, 0, m + 40, 48, h, 32, spub)) goto out;
    if (!fl_ct_eq(spub, p->remote_pub, 32)) goto out;           /* unknown peer */
    if (mix_hash(h, m + 40, 48)) goto out;
    if (mix_dh(c, k, p->local_priv, p->remote_pub)) goto out;
    if (fl_aead_open(k, 0, m + 88, 28, h, 32, ts)) goto out;
    if (memcmp(ts, p->last_timestamp, 12) <= 0) goto out;        /* replayed initiation */
    if (mix_hash(h, m + 88, 28)) goto out;

    memcpy(p->last_timestamp, ts, 12);
    memcpy(p->hs_chain, c, 32);
    memcpy(p->hs_hash, h, 32);
    memcpy(p->hs_remote_eph, eph, 32);
    p->hs_remote_index = get32(m + 4);
    p->hs = FL_WG_HS_INIT_CONSUMED;
    p->last_recv_ms = now_ms;
    rc = 0;
out:
    fl_secure_zero(c, sizeof c); fl_secure_zero(h, sizeof h); fl_secure_zero(k, sizeof k);
    return rc;
}

/* ------------------------------------------------------------ response */

static void keypair_install(fl_wg_peer *p, fl_wg_keypair *slot, const uint8_t send[32], const uint8_t recv[32],
                            int initiator, long long now_ms) {
    memset(slot, 0, sizeof *slot);
    memcpy(slot->send_key, send, 32);
    memcpy(slot->recv_key, recv, 32);
    slot->initiator = initiator;
    slot->local_index = p->hs_local_index;
    slot->remote_index = p->hs_remote_index;
    slot->created_ms = now_ms;
    slot->valid = 1;
}

static void rotate_in_current(fl_wg_peer *p, const fl_wg_keypair *kp) {
    if (p->current.valid) p->previous = p->current;
    p->current = *kp;
}

int fl_wg_create_response(fl_wg_peer *p, long long now_ms, uint8_t out[FL_WG_RESPONSE_LEN]) {
    uint8_t t[32], k[32], send[32], recv[32];
    int rc = -1;
    if (p->hs != FL_WG_HS_INIT_CONSUMED) return -1;
    memset(out, 0, FL_WG_RESPONSE_LEN);
    if (gen_ephemeral(p)) goto out;
    p->hs_local_index = new_index(p);
    out[0] = FL_WG_MSG_RESPONSE;
    put32(out + 4, p->hs_local_index);
    put32(out + 8, p->hs_remote_index);
    memcpy(out + 12, p->hs_eph_pub, 32);
    if (kdf(p->hs_chain, p->hs_eph_pub, 32, p->hs_chain, NULL, NULL)) goto out;
    if (mix_hash(p->hs_hash, p->hs_eph_pub, 32)) goto out;
    if (mix_dh(p->hs_chain, NULL, p->hs_eph_priv, p->hs_remote_eph)) goto out;
    if (mix_dh(p->hs_chain, NULL, p->hs_eph_priv, p->remote_pub)) goto out;
    if (kdf(p->hs_chain, p->psk, 32, p->hs_chain, t, k)) goto out;
    if (mix_hash(p->hs_hash, t, 32)) goto out;
    if (fl_aead_seal(k, 0, k, 0, p->hs_hash, 32, out + 44)) goto out;
    if (mix_hash(p->hs_hash, out + 44, 16)) goto out;
    if (add_macs(p, now_ms, out, FL_WG_RESPONSE_LEN)) goto out;
    /* responder: (T_recv, T_send) = KDF2(C, "") */
    if (kdf(p->hs_chain, NULL, 0, recv, send, NULL)) goto out;
    keypair_install(p, &p->next, send, recv, 0, now_ms);
    p->hs = FL_WG_HS_NONE;
    p->last_sent_ms = now_ms;
    rc = 0;
out:
    fl_secure_zero(t, sizeof t); fl_secure_zero(k, sizeof k);
    fl_secure_zero(send, sizeof send); fl_secure_zero(recv, sizeof recv);
    fl_secure_zero(p->hs_chain, 32); fl_secure_zero(p->hs_hash, 32);
    fl_secure_zero(p->hs_eph_priv, 32);
    return rc;
}

int fl_wg_consume_response(fl_wg_peer *p, long long now_ms, const uint8_t *m, size_t n) {
    uint8_t c[32], h[32], t[32], k[32], send[32], recv[32];
    int rc = -1;
    if (fl_wg_msg_type(m, n) != FL_WG_MSG_RESPONSE || p->hs != FL_WG_HS_INIT_SENT) return -1;
    if (get32(m + 8) != p->hs_local_index || check_mac1(p, m, n)) return -1;
    memcpy(c, p->hs_chain, 32);
    memcpy(h, p->hs_hash, 32);
    const uint8_t *eph = m + 12;
    if (kdf(c, eph, 32, c, NULL, NULL)) goto out;
    if (mix_hash(h, eph, 32)) goto out;
    if (mix_dh(c, NULL, p->hs_eph_priv, eph)) goto out;
    if (mix_dh(c, NULL, p->local_priv, eph)) goto out;
    if (kdf(c, p->psk, 32, c, t, k)) goto out;
    if (mix_hash(h, t, 32)) goto out;
    uint8_t dummy[16];
    if (fl_aead_open(k, 0, m + 44, 16, h, 32, dummy)) goto out;
    if (mix_hash(h, m + 44, 16)) goto out;
    /* initiator: (T_send, T_recv) = KDF2(C, "") */
    if (kdf(c, NULL, 0, send, recv, NULL)) goto out;
    p->hs_remote_index = get32(m + 4);
    fl_wg_keypair kp;
    keypair_install(p, &kp, send, recv, 1, now_ms);
    rotate_in_current(p, &kp);
    fl_secure_zero(&kp, sizeof kp);
    p->hs = FL_WG_HS_NONE;
    p->hs_started_ms = 0;
    p->last_handshake_ms = now_ms ? now_ms : 1;
    p->last_recv_ms = now_ms;
    fl_secure_zero(p->hs_eph_priv, 32);
    rc = 0;
out:
    fl_secure_zero(c, sizeof c); fl_secure_zero(h, sizeof h); fl_secure_zero(t, sizeof t);
    fl_secure_zero(k, sizeof k); fl_secure_zero(send, sizeof send); fl_secure_zero(recv, sizeof recv);
    return rc;
}

/* ------------------------------------------------------------ cookies */

int fl_wg_consume_cookie(fl_wg_peer *p, long long now_ms, const uint8_t *m, size_t n) {
    if (fl_wg_msg_type(m, n) != FL_WG_MSG_COOKIE || !p->last_mac1_valid) return -1;
    uint32_t rcv = get32(m + 4);
    if (rcv != p->hs_local_index && rcv != p->current.local_index && rcv != p->next.local_index) return -1;
    uint8_t cookie[16];
    if (fl_xaead_open(p->cookie_key_r, m + 8, m + 32, 32, p->last_mac1, 16, cookie)) return -1;
    memcpy(p->cookie, cookie, 16);
    p->cookie_ms = now_ms ? now_ms : 1;
    p->cookie_valid = 1;
    fl_secure_zero(cookie, sizeof cookie);
    return 0;
}

int fl_wg_create_cookie_reply(const fl_wg_peer *p, const uint8_t *msg, size_t msg_len, uint32_t receiver_index,
                              const uint8_t cookie[16], const uint8_t nonce[24], uint8_t out[FL_WG_COOKIE_LEN]) {
    if (msg_len < 32) return -1;
    memset(out, 0, FL_WG_COOKIE_LEN);
    out[0] = FL_WG_MSG_COOKIE;
    put32(out + 4, receiver_index);
    memcpy(out + 8, nonce, 24);
    /* the cookie key is keyed to the sender of the cookie reply (us = responder) */
    return fl_xaead_seal(p->cookie_key_l, nonce, cookie, 16, msg + msg_len - 32, 16, out + 32);
}

/* ------------------------------------------------------------ data */

size_t fl_wg_data_len(size_t n) { return FL_WG_DATA_HDR_LEN + ((n + 15) & ~(size_t)15) + FL_WG_TAG_LEN; }

static int keypair_usable_send(const fl_wg_keypair *kp, long long now_ms) {
    return kp->valid && kp->send_counter < FL_WG_REJECT_AFTER_MESSAGES &&
           now_ms - kp->created_ms < FL_WG_REJECT_AFTER_TIME;
}

int fl_wg_can_send(const fl_wg_peer *p, long long now_ms) { return keypair_usable_send(&p->current, now_ms); }

long fl_wg_encrypt(fl_wg_peer *p, long long now_ms, const uint8_t *pkt, size_t n, uint8_t *out, size_t cap) {
    fl_wg_keypair *kp = &p->current;
    if (!keypair_usable_send(kp, now_ms)) return -1;
    size_t padded = (n + 15) & ~(size_t)15, total = fl_wg_data_len(n);
    if (cap < total || padded > 65535) return -1;
    uint8_t buf[65536];
    if (n) memcpy(buf, pkt, n);
    memset(buf + n, 0, padded - n);
    out[0] = FL_WG_MSG_DATA; out[1] = out[2] = out[3] = 0;
    put32(out + 4, kp->remote_index);
    put64(out + 8, kp->send_counter);
    if (fl_aead_seal(kp->send_key, kp->send_counter, buf, padded, NULL, 0, out + 16)) return -1;
    kp->send_counter++;
    p->last_sent_ms = now_ms;
    if (n) p->last_data_sent_ms = now_ms;
    return (long)total;
}

static int replay_check(const fl_wg_keypair *kp, uint64_t ctr) {
    if (ctr >= FL_WG_REJECT_AFTER_MESSAGES) return -1;
    if (ctr + 1 > kp->replay_top) return 0;                          /* newer than anything seen */
    if (kp->replay_top - (ctr + 1) >= FL_WG_REPLAY_WINDOW) return -1; /* too old */
    uint64_t bit = ctr % FL_WG_REPLAY_WINDOW;
    return (kp->replay_bits[bit / 64] >> (bit % 64)) & 1 ? -1 : 0;
}

static void replay_mark(fl_wg_keypair *kp, uint64_t ctr) {
    if (ctr + 1 > kp->replay_top) {
        uint64_t delta = ctr + 1 - kp->replay_top;
        if (delta >= FL_WG_REPLAY_WINDOW) memset(kp->replay_bits, 0, sizeof kp->replay_bits);
        else for (uint64_t c = kp->replay_top; c <= ctr; c++) {
            uint64_t b = c % FL_WG_REPLAY_WINDOW;
            kp->replay_bits[b / 64] &= ~(1ULL << (b % 64));
        }
        kp->replay_top = ctr + 1;
    }
    uint64_t bit = ctr % FL_WG_REPLAY_WINDOW;
    kp->replay_bits[bit / 64] |= 1ULL << (bit % 64);
}

long fl_wg_decrypt(fl_wg_peer *p, long long now_ms, const uint8_t *m, size_t n, uint8_t *out, size_t cap) {
    if (fl_wg_msg_type(m, n) != FL_WG_MSG_DATA) return -1;
    uint32_t idx = get32(m + 4);
    uint64_t ctr = get64(m + 8);
    fl_wg_keypair *kp = NULL;
    if (p->current.valid && p->current.local_index == idx) kp = &p->current;
    else if (p->next.valid && p->next.local_index == idx) kp = &p->next;
    else if (p->previous.valid && p->previous.local_index == idx) kp = &p->previous;
    if (!kp || now_ms - kp->created_ms >= FL_WG_REJECT_AFTER_TIME) return -1;
    size_t clen = n - FL_WG_DATA_HDR_LEN;
    if (clen - FL_WG_TAG_LEN > cap) return -1;
    if (replay_check(kp, ctr)) return -1;
    if (fl_aead_open(kp->recv_key, ctr, m + 16, clen, NULL, 0, out)) return -1;
    replay_mark(kp, ctr);
    if (kp == &p->next) {               /* responder: first data confirms the new session */
        fl_wg_keypair k2 = p->next;
        memset(&p->next, 0, sizeof p->next);
        rotate_in_current(p, &k2);
        fl_secure_zero(&k2, sizeof k2);
        p->last_handshake_ms = now_ms ? now_ms : 1;
        kp = &p->current;
    }
    p->last_recv_ms = now_ms;
    long plen = (long)(clen - FL_WG_TAG_LEN);
    if (plen) p->last_data_recv_ms = now_ms;
    return plen;
}

size_t fl_wg_ip_len(const uint8_t *pkt, size_t n) {
    if (n < 1) return 0;
    int ver = pkt[0] >> 4;
    size_t len = 0;
    if (ver == 4 && n >= 20) len = ((size_t)pkt[2] << 8) | pkt[3];
    else if (ver == 6 && n >= 40) len = 40 + (((size_t)pkt[4] << 8) | pkt[5]);
    else return 0;
    return len <= n ? len : 0;
}

/* ------------------------------------------------------------ timers */

int fl_wg_timers(fl_wg_peer *p, long long now_ms, int want_session) {
    int act = 0;
    const fl_wg_keypair *cur = &p->current;
    int usable = fl_wg_can_send(p, now_ms);

    if (p->hs == FL_WG_HS_INIT_SENT) {
        if (now_ms - p->hs_started_ms >= FL_WG_REKEY_ATTEMPT_TIME) {
            p->hs = FL_WG_HS_NONE;
            p->hs_started_ms = 0;
            act |= FL_WG_ACT_HANDSHAKE_GAVE_UP;
        } else if (now_ms - p->hs_last_sent_ms >= FL_WG_REKEY_TIMEOUT) {
            act |= FL_WG_ACT_SEND_INITIATION;          /* retransmit */
        }
        return act;
    }
    /* need a (new) session */
    if (want_session && !usable) act |= FL_WG_ACT_SEND_INITIATION;
    else if (usable && cur->initiator &&
             (cur->send_counter >= FL_WG_REKEY_AFTER_MESSAGES || now_ms - cur->created_ms >= FL_WG_REKEY_AFTER_TIME))
        act |= FL_WG_ACT_SEND_INITIATION;
    /* data sent but nothing heard back */
    if (usable && p->last_data_sent_ms > p->last_recv_ms &&
        now_ms - p->last_data_sent_ms >= FL_WG_KEEPALIVE_TIMEOUT + FL_WG_REKEY_TIMEOUT) {
        act |= FL_WG_ACT_SEND_INITIATION | FL_WG_ACT_SESSION_DEAD;
        p->last_data_sent_ms = p->last_recv_ms;      /* fire once */
    }
    if (usable && !(act & FL_WG_ACT_SEND_INITIATION)) {
        /* passive keepalive: received data, sent nothing for KEEPALIVE_TIMEOUT */
        if (p->last_data_recv_ms > p->last_sent_ms && now_ms - p->last_data_recv_ms >= FL_WG_KEEPALIVE_TIMEOUT)
            act |= FL_WG_ACT_SEND_KEEPALIVE;
        /* persistent keepalive */
        if (p->persistent_keepalive_ms && now_ms - p->last_sent_ms >= p->persistent_keepalive_ms)
            act |= FL_WG_ACT_SEND_KEEPALIVE;
    }
    return act;
}

/* ------------------------------------------------------------ detect packets */

void fl_wg_detect_ping(uint32_t seq, uint64_t unix_sec, uint32_t nsec, uint8_t out[24]) {
    memset(out, 0, 24);
    out[0] = FL_WG_MSG_DETECT;
    out[6] = 0x0d;
    put32(out + 8, seq);
    uint8_t tai[12];
    fl_tai64n(unix_sec, nsec, tai);
    memcpy(out + 12, tai, 12);
}

int fl_wg_detect_parse(const uint8_t *m, size_t n, int *detect_type, uint32_t *seq) {
    if (n < 8 || m[0] != FL_WG_MSG_DETECT || m[4] || m[5]) return -1;
    if (detect_type) *detect_type = m[6];
    if (m[6] == 0x0d) {
        if (n < 24) return -1;
        if (seq) *seq = get32(m + 8);
        return 1;
    }
    return 0;
}

void fl_wg_detect_tracker_init(fl_wg_detect_tracker *t, uint32_t first_seq) {
    memset(t, 0, sizeof *t);
    t->next_seq = first_seq;
    t->last_rtt_ms = -1;
    t->min_rtt_ms = -1;
    t->max_rtt_ms = -1;
}

uint32_t fl_wg_detect_tracker_ping(fl_wg_detect_tracker *t, long long now_ms,
                                   uint64_t unix_sec, uint32_t nsec, uint8_t out[24]) {
    if (t->outstanding) t->lost++;
    uint32_t seq = t->next_seq++;
    fl_wg_detect_ping(seq, unix_sec, nsec, out);
    t->outstanding = 1;
    t->outstanding_seq = seq;
    t->sent_ms = now_ms;
    t->sent++;
    return seq;
}

int fl_wg_detect_tracker_consume(fl_wg_detect_tracker *t, const uint8_t *m, size_t n, long long now_ms) {
    int type = 0;
    uint32_t seq = 0;
    int rc = fl_wg_detect_parse(m, n, &type, &seq);
    if (rc <= 0) return rc;
    if (!t->outstanding || seq != t->outstanding_seq) return -1;
    long long rtt = now_ms - t->sent_ms;
    if (rtt < 0) rtt = 0;
    t->outstanding = 0;
    t->received++;
    t->last_rtt_ms = rtt;
    if (t->min_rtt_ms < 0 || rtt < t->min_rtt_ms) t->min_rtt_ms = rtt;
    if (rtt > t->max_rtt_ms) t->max_rtt_ms = rtt;
    t->rtt_sum_ms += rtt;
    return 1;
}

long long fl_wg_detect_tracker_avg_rtt_ms(const fl_wg_detect_tracker *t) {
    return t->received ? t->rtt_sum_ms / (long long)t->received : -1;
}

/* <0 when a ranks before b */
static int detect_cmp(const fl_wg_detect_tracker *a, const fl_wg_detect_tracker *b) {
    int a_live = a->received > 0, b_live = b->received > 0;
    if (a_live != b_live) return a_live ? -1 : 1;
    double a_loss = a->sent ? (double)a->lost / (double)a->sent : 1.0;
    double b_loss = b->sent ? (double)b->lost / (double)b->sent : 1.0;
    if (a_loss != b_loss) return a_loss < b_loss ? -1 : 1;
    long long a_rtt = fl_wg_detect_tracker_avg_rtt_ms(a);
    long long b_rtt = fl_wg_detect_tracker_avg_rtt_ms(b);
    if (a_rtt < 0) a_rtt = 1LL << 60;
    if (b_rtt < 0) b_rtt = 1LL << 60;
    if (a_rtt != b_rtt) return a_rtt < b_rtt ? -1 : 1;
    return 0;
}

void fl_wg_detect_rank(const fl_wg_detect_tracker *t, int n, int *order) {
    for (int i = 0; i < n; i++) order[i] = i;
    /* insertion sort: candidate counts are small and stability matters */
    for (int i = 1; i < n; i++) {
        int idx = order[i], j = i - 1;
        while (j >= 0 && detect_cmp(&t[idx], &t[order[j]]) < 0) {
            order[j + 1] = order[j];
            j--;
        }
        order[j + 1] = idx;
    }
}
