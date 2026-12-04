/* fl_wg_noise.h - WireGuard protocol state for ONE peer (SPEC_VPN.md §1).
 *
 * Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s, message formats and timers as in the
 * public WireGuard protocol description, with the construction *identifier*
 * selectable (SPEC_VPN §1.2):
 *   protocol_version "v2" -> "CorpLink v1 vpn@feilian-----------" (34 bytes)
 *   anything else         -> "WireGuard v1 zx2c4 Jason@zx2c4.com"
 *
 * Pure state machine: no sockets, no threads, no clock reads. Time is passed
 * in as monotonic milliseconds; randomness and the TAI64N timestamp can be
 * overridden for known-answer tests. Both roles are implemented: the client
 * normally initiates, but a server may initiate a re-key, and the tests run
 * two of these endpoints against each other. Not thread-safe (the data-plane
 * thread owns it). */
#ifndef FL_WG_NOISE_H
#define FL_WG_NOISE_H

#include <stddef.h>
#include <stdint.h>

#define FL_WG_ID_CORPLINK "CorpLink v1 vpn@feilian-----------"
#define FL_WG_ID_STOCK    "WireGuard v1 zx2c4 Jason@zx2c4.com"

enum {
    FL_WG_MSG_INITIATION = 1,
    FL_WG_MSG_RESPONSE   = 2,
    FL_WG_MSG_COOKIE     = 3,
    FL_WG_MSG_DATA       = 4,
    FL_WG_MSG_DETECT     = 0x81    /* CorpLink in-band detect/ping (§1.6) */
};

#define FL_WG_INITIATION_LEN 148
#define FL_WG_RESPONSE_LEN   92
#define FL_WG_COOKIE_LEN     64
#define FL_WG_DATA_HDR_LEN   16
#define FL_WG_DATA_MIN_LEN   32     /* header + tag */

/* protocol constants (milliseconds where time) */
#define FL_WG_REKEY_AFTER_MESSAGES  (1ULL << 60)
#define FL_WG_REJECT_AFTER_MESSAGES (UINT64_MAX - (1ULL << 13))
#define FL_WG_REKEY_AFTER_TIME      120000LL
#define FL_WG_REJECT_AFTER_TIME     180000LL
#define FL_WG_REKEY_ATTEMPT_TIME     90000LL
#define FL_WG_REKEY_TIMEOUT           5000LL
#define FL_WG_KEEPALIVE_TIMEOUT      10000LL
#define FL_WG_COOKIE_LIFETIME       120000LL
#define FL_WG_PERSISTENT_KEEPALIVE   25000LL   /* SPEC_VPN §1.3 (vendor uses 25 s) */
#define FL_WG_REPLAY_WINDOW          2048

typedef struct fl_wg_keypair {
    int valid;
    int initiator;               /* we created the initiation that produced it */
    uint8_t send_key[32], recv_key[32];
    uint64_t send_counter;
    uint32_t local_index, remote_index;
    long long created_ms;
    /* replay window (ring of FL_WG_REPLAY_WINDOW bits) */
    uint64_t replay_top;         /* highest accepted counter + 1 (0 = none yet) */
    uint64_t replay_bits[FL_WG_REPLAY_WINDOW / 64];
} fl_wg_keypair;

typedef enum fl_wg_hs_state {
    FL_WG_HS_NONE = 0,
    FL_WG_HS_INIT_SENT,          /* initiator: waiting for the response */
    FL_WG_HS_INIT_CONSUMED       /* responder: initiation consumed, response not yet built */
} fl_wg_hs_state;

typedef void (*fl_wg_rand_fn)(void *user, uint8_t *out, size_t n);
typedef void (*fl_wg_tai_fn)(void *user, uint8_t out[12]);

typedef struct fl_wg_peer {
    /* configuration */
    uint8_t local_priv[32], local_pub[32];
    uint8_t remote_pub[32];
    uint8_t psk[32];             /* zero when the server sent none */
    char identifier[64];
    uint8_t chain_r[32], hash_r[32];   /* initial C/H keyed to the REMOTE static (we initiate) */
    uint8_t chain_l[32], hash_l[32];   /* ... keyed to OUR static (we respond) */
    uint8_t mac1_key_r[32], cookie_key_r[32];   /* for messages we send to the remote */
    uint8_t mac1_key_l[32], cookie_key_l[32];   /* for messages the remote sends to us */

    /* handshake in progress */
    fl_wg_hs_state hs;
    uint8_t hs_chain[32], hs_hash[32];
    uint8_t hs_eph_priv[32], hs_eph_pub[32];
    uint8_t hs_remote_eph[32];
    uint32_t hs_local_index, hs_remote_index;
    long long hs_started_ms;     /* first initiation of this attempt (for REKEY_ATTEMPT_TIME) */
    long long hs_last_sent_ms;   /* last initiation (re)sent */
    uint8_t last_mac1[16];       /* mac1 of our last handshake message (cookie AD) */
    int last_mac1_valid;
    uint8_t last_timestamp[12];  /* responder: newest TAI64N accepted (replay protection) */

    /* cookie from a cookie reply (MAC2 key) */
    uint8_t cookie[16];
    long long cookie_ms;
    int cookie_valid;

    /* sessions */
    fl_wg_keypair current, previous, next;   /* next = responder keypair awaiting first data */

    /* activity (for timers) */
    long long last_sent_ms, last_recv_ms;          /* any authenticated message */
    long long last_data_sent_ms, last_data_recv_ms;/* non-keepalive data */
    long long last_handshake_ms;                   /* completed handshake, 0 = never */
    long long persistent_keepalive_ms;             /* 0 = off */

    /* test hooks (NULL -> OpenSSL RAND / wall clock) */
    fl_wg_rand_fn rand_fn;
    void *rand_user;
    fl_wg_tai_fn tai_fn;
    void *tai_user;
} fl_wg_peer;

/* identifier for a /vpn/conn protocol_version value */
const char *fl_wg_identifier_for(const char *protocol_version);

/* Set up a peer. psk may be NULL. identifier NULL -> CorpLink identifier.
 * Returns 0 on success. */
int fl_wg_peer_init(fl_wg_peer *p, const uint8_t local_priv[32], const uint8_t remote_pub[32],
                    const uint8_t *psk, const char *identifier);
void fl_wg_peer_wipe(fl_wg_peer *p);

/* message type of a received buffer (0 when malformed/too short) */
int fl_wg_msg_type(const uint8_t *m, size_t n);

/* ---- handshake. All return 0 on success, -1 on failure (message dropped). */
int fl_wg_create_initiation(fl_wg_peer *p, long long now_ms, uint8_t out[FL_WG_INITIATION_LEN]);
int fl_wg_consume_initiation(fl_wg_peer *p, long long now_ms, const uint8_t *m, size_t n);
int fl_wg_create_response(fl_wg_peer *p, long long now_ms, uint8_t out[FL_WG_RESPONSE_LEN]);
int fl_wg_consume_response(fl_wg_peer *p, long long now_ms, const uint8_t *m, size_t n);
int fl_wg_consume_cookie(fl_wg_peer *p, long long now_ms, const uint8_t *m, size_t n);
/* responder side cookie reply (tests / completeness): encrypts `cookie` for the
 * handshake message `msg` (its mac1 is the AD) using the given nonce */
int fl_wg_create_cookie_reply(const fl_wg_peer *p, const uint8_t *msg, size_t msg_len, uint32_t receiver_index,
                              const uint8_t cookie[16], const uint8_t nonce[24], uint8_t out[FL_WG_COOKIE_LEN]);

/* ---- transport data */
/* bytes needed to encrypt an n-byte packet (padded to 16) */
size_t fl_wg_data_len(size_t n);
/* Encrypt one IP packet (n = 0 -> keepalive). Returns the message length, or
 * -1 when no usable keypair exists (caller should start a handshake). */
long fl_wg_encrypt(fl_wg_peer *p, long long now_ms, const uint8_t *pkt, size_t n, uint8_t *out, size_t cap);
/* Decrypt a data message. Returns the inner length (0 = keepalive; padding is
 * NOT stripped, use fl_wg_ip_len), or -1 when it fails authentication / is a
 * replay / has no matching keypair. */
long fl_wg_decrypt(fl_wg_peer *p, long long now_ms, const uint8_t *m, size_t n, uint8_t *out, size_t cap);
/* length of the IP packet at the start of a decrypted payload (strips WireGuard padding) */
size_t fl_wg_ip_len(const uint8_t *pkt, size_t n);

/* ---- timers */
enum {
    FL_WG_ACT_SEND_INITIATION = 1 << 0,
    FL_WG_ACT_SEND_KEEPALIVE  = 1 << 1,
    FL_WG_ACT_HANDSHAKE_GAVE_UP = 1 << 2,   /* REKEY_ATTEMPT_TIME elapsed without success */
    FL_WG_ACT_SESSION_DEAD    = 1 << 3      /* data sent, nothing back for KEEPALIVE+REKEY timeout */
};
/* Decide what is due at now_ms (call every ~100-250 ms and after events).
 * `want_session` = there is traffic waiting or the tunnel must stay up. */
int fl_wg_timers(fl_wg_peer *p, long long now_ms, int want_session);
/* true when current keypair can send (exists, not expired) */
int fl_wg_can_send(const fl_wg_peer *p, long long now_ms);

/* ---- CorpLink detect packets (§1.6) */
/* 24-byte ping, detect type 13 */
void fl_wg_detect_ping(uint32_t seq, uint64_t unix_sec, uint32_t nsec, uint8_t out[24]);
/* validate a detect reply; for pings returns 1 and sets *seq; -1 if malformed */
int fl_wg_detect_parse(const uint8_t *m, size_t n, int *detect_type, uint32_t *seq);

/* Detect-ping tracker: one outstanding ping at a time, RTT/loss statistics.
 * Pure state machine (time passed in), used to rank candidate gateways or
 * transports by measured loss then RTT. Whether a live gateway answers
 * 0x81 pings at all is still a live-tenant question (README Q13); callers
 * must treat "no replies" as unknown, not as proof a gateway is down. */
typedef struct fl_wg_detect_tracker {
    uint32_t next_seq;
    uint32_t outstanding_seq;
    int outstanding;
    long long sent_ms;
    uint64_t sent, received, lost;   /* lost = superseded before a reply */
    long long last_rtt_ms;           /* -1 = no reply yet */
    long long min_rtt_ms, max_rtt_ms;
    long long rtt_sum_ms;
} fl_wg_detect_tracker;

void fl_wg_detect_tracker_init(fl_wg_detect_tracker *t, uint32_t first_seq);
/* Build the next ping into out[24] and record it as outstanding (a previous
 * unanswered ping counts as lost). Returns the sequence number used. */
uint32_t fl_wg_detect_tracker_ping(fl_wg_detect_tracker *t, long long now_ms,
                                   uint64_t unix_sec, uint32_t nsec, uint8_t out[24]);
/* Feed a received packet: 1 = matched ping reply (RTT recorded),
 * 0 = other detect packet, -1 = malformed or unmatched sequence. */
int fl_wg_detect_tracker_consume(fl_wg_detect_tracker *t, const uint8_t *m, size_t n, long long now_ms);
/* Mean RTT of replies, or -1 when none arrived. */
long long fl_wg_detect_tracker_avg_rtt_ms(const fl_wg_detect_tracker *t);
/* Rank n trackers best-first into order[] (indices): candidates with at
 * least one reply before silent ones, then lower loss ratio, then lower
 * mean RTT. Stable for ties. n is bounded by the caller's arrays. */
void fl_wg_detect_rank(const fl_wg_detect_tracker *t, int n, int *order);

#endif
