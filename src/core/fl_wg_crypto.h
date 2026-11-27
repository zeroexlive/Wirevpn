/* fl_wg_crypto.h - the primitives WireGuard needs, on OpenSSL EVP only:
 *   X25519, ChaCha20-Poly1305 (RFC 8439), XChaCha20-Poly1305 (cookie replies),
 *   BLAKE2s-256 hash, HMAC-BLAKE2s, keyed BLAKE2s-128 (MAC1/MAC2), TAI64N.
 * No other crypto library is used. XChaCha20 is built from HChaCha20, which
 * is derived from OpenSSL's raw ChaCha20 keystream (see fl_wg_crypto.c). */
#ifndef FL_WG_CRYPTO_H
#define FL_WG_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define FL_WG_KEY_LEN   32
#define FL_WG_HASH_LEN  32
#define FL_WG_MAC_LEN   16
#define FL_WG_TAG_LEN   16
#define FL_WG_TAI64N_LEN 12

/* X25519 (RFC 7748). All return 0 on success. */
int fl_x25519_keygen(uint8_t priv[32], uint8_t pub[32]);           /* fresh random keypair */
int fl_x25519_public(const uint8_t priv[32], uint8_t pub[32]);
int fl_x25519_shared(const uint8_t priv[32], const uint8_t peer_pub[32], uint8_t out[32]);

/* BLAKE2s-256 over the concatenation a||b (b may be NULL) */
int fl_blake2s(const void *a, size_t an, const void *b, size_t bn, uint8_t out[32]);
/* HMAC-BLAKE2s (RFC 2104 with BLAKE2s-256, 64-byte block) */
int fl_hmac_blake2s(const uint8_t *key, size_t klen, const void *p, size_t n, uint8_t out[32]);
/* keyed BLAKE2s with 16-byte output (WireGuard MAC); key 1..32 bytes */
int fl_blake2s_mac16(const uint8_t *key, size_t klen, const void *p, size_t n, uint8_t out[16]);

/* ChaCha20-Poly1305 with the WireGuard nonce (32 zero bits || counter LE64).
 * seal writes n + 16 bytes; open returns 0 when the tag verifies. */
int fl_aead_seal(const uint8_t key[32], uint64_t counter, const uint8_t *pt, size_t n,
                 const uint8_t *ad, size_t adn, uint8_t *out);
int fl_aead_open(const uint8_t key[32], uint64_t counter, const uint8_t *ct, size_t n /* incl. tag */,
                 const uint8_t *ad, size_t adn, uint8_t *out);
/* raw 12-byte-nonce variant (tests) */
int fl_chachapoly_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *pt, size_t n,
                       const uint8_t *ad, size_t adn, uint8_t *out);
int fl_chachapoly_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *ct, size_t n,
                       const uint8_t *ad, size_t adn, uint8_t *out);

/* HChaCha20 (draft-irtf-cfrg-xchacha) and XChaCha20-Poly1305 (24-byte nonce) */
int fl_hchacha20(const uint8_t key[32], const uint8_t nonce16[16], uint8_t out[32]);
int fl_xaead_seal(const uint8_t key[32], const uint8_t nonce[24], const uint8_t *pt, size_t n,
                  const uint8_t *ad, size_t adn, uint8_t *out);
int fl_xaead_open(const uint8_t key[32], const uint8_t nonce[24], const uint8_t *ct, size_t n,
                  const uint8_t *ad, size_t adn, uint8_t *out);

/* TAI64N label for unix time: BE64(2^62 + 10 + sec) || BE32(nsec) */
void fl_tai64n(uint64_t unix_sec, uint32_t nsec, uint8_t out[12]);
/* current wall clock as TAI64N */
void fl_tai64n_now(uint8_t out[12]);

/* constant-time compare, 1 when equal */
int fl_ct_eq(const void *a, const void *b, size_t n);

#endif
