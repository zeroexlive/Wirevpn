/* fl_wg_crypto.c - see fl_wg_crypto.h. OpenSSL 3 EVP only. */
#include "fl_wg_crypto.h"
#include "fl_util.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <string.h>
#include <time.h>

/* ------------------------------------------------------------ X25519 */

int fl_x25519_public(const uint8_t priv[32], uint8_t pub[32]) {
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
    if (!k) return -1;
    size_t n = 32;
    int ok = EVP_PKEY_get_raw_public_key(k, pub, &n) == 1 && n == 32;
    EVP_PKEY_free(k);
    return ok ? 0 : -1;
}

int fl_x25519_keygen(uint8_t priv[32], uint8_t pub[32]) {
    if (fl_random_bytes(priv, 32)) return -1;
    /* RFC 7748 clamping (OpenSSL clamps internally too; WireGuard stores clamped keys) */
    priv[0] &= 248;
    priv[31] = (uint8_t)((priv[31] & 127) | 64);
    return fl_x25519_public(priv, pub);
}

int fl_x25519_shared(const uint8_t priv[32], const uint8_t peer_pub[32], uint8_t out[32]) {
    int rc = -1;
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
    EVP_PKEY *p = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pub, 32);
    EVP_PKEY_CTX *ctx = k ? EVP_PKEY_CTX_new(k, NULL) : NULL;
    size_t n = 32;
    if (ctx && p && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, p) == 1 &&
        EVP_PKEY_derive(ctx, out, &n) == 1 && n == 32) {
        static const uint8_t zero[32];
        rc = fl_ct_eq(out, zero, 32) ? -1 : 0;   /* reject low-order points */
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(p);
    EVP_PKEY_free(k);
    return rc;
}

/* ------------------------------------------------------------ BLAKE2s */

int fl_blake2s(const void *a, size_t an, const void *b, size_t bn, uint8_t out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int n = 0;
    int ok = ctx && EVP_DigestInit_ex(ctx, EVP_blake2s256(), NULL) == 1 &&
             (an == 0 || EVP_DigestUpdate(ctx, a, an) == 1) &&
             (!b || bn == 0 || EVP_DigestUpdate(ctx, b, bn) == 1) &&
             EVP_DigestFinal_ex(ctx, out, &n) == 1 && n == 32;
    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

int fl_hmac_blake2s(const uint8_t *key, size_t klen, const void *p, size_t n, uint8_t out[32]) {
    /* explicit RFC 2104 so it does not depend on EVP_MAC "HMAC" accepting BLAKE2s */
    uint8_t k0[64] = {0}, ipad[64], opad[64], inner[32];
    if (klen > 64) { if (fl_blake2s(key, klen, NULL, 0, k0)) return -1; }
    else if (klen) memcpy(k0, key, klen);
    for (int i = 0; i < 64; i++) { ipad[i] = k0[i] ^ 0x36; opad[i] = k0[i] ^ 0x5c; }
    int rc = fl_blake2s(ipad, 64, p, n, inner);
    if (!rc) rc = fl_blake2s(opad, 64, inner, 32, out);
    fl_secure_zero(k0, sizeof k0);
    fl_secure_zero(ipad, sizeof ipad);
    fl_secure_zero(opad, sizeof opad);
    fl_secure_zero(inner, sizeof inner);
    return rc;
}

int fl_blake2s_mac16(const uint8_t *key, size_t klen, const void *p, size_t n, uint8_t out[16]) {
    if (!klen || klen > 32) return -1;
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "BLAKE2SMAC", NULL);
    EVP_MAC_CTX *ctx = mac ? EVP_MAC_CTX_new(mac) : NULL;
    size_t sz = 16, outl = 0;
    OSSL_PARAM params[2] = { OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &sz), OSSL_PARAM_construct_end() };
    int ok = ctx && EVP_MAC_init(ctx, key, klen, params) == 1 && EVP_MAC_update(ctx, p, n) == 1 &&
             EVP_MAC_final(ctx, out, &outl, 16) == 1 && outl == 16;
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return ok ? 0 : -1;
}

/* ------------------------------------------------------------ ChaCha20-Poly1305 */

static int chachapoly(int enc, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *in, size_t n,
                      const uint8_t *ad, size_t adn, uint8_t *out) {
    if (!enc && n < FL_WG_TAG_LEN) return -1;
    size_t body = enc ? n : n - FL_WG_TAG_LEN;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, ok = 0;
    if (!ctx) return -1;
    if (EVP_CipherInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL, enc) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1) goto done;
    if (EVP_CipherInit_ex(ctx, NULL, NULL, key, nonce, enc) != 1) goto done;
    if (!enc && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, FL_WG_TAG_LEN, (void *)(in + body)) != 1) goto done;
    if (adn && EVP_CipherUpdate(ctx, NULL, &len, ad, (int)adn) != 1) goto done;
    if (body && EVP_CipherUpdate(ctx, out, &len, in, (int)body) != 1) goto done;
    if (EVP_CipherFinal_ex(ctx, out + body, &len) != 1) goto done;
    if (enc && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, FL_WG_TAG_LEN, out + body) != 1) goto done;
    ok = 1;
done:
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}

int fl_chachapoly_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *pt, size_t n,
                       const uint8_t *ad, size_t adn, uint8_t *out) {
    return chachapoly(1, key, nonce, pt, n, ad, adn, out);
}

int fl_chachapoly_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *ct, size_t n,
                       const uint8_t *ad, size_t adn, uint8_t *out) {
    return chachapoly(0, key, nonce, ct, n, ad, adn, out);
}

static void wg_nonce(uint64_t counter, uint8_t nonce[12]) {
    memset(nonce, 0, 4);
    for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(counter >> (8 * i));
}

int fl_aead_seal(const uint8_t key[32], uint64_t counter, const uint8_t *pt, size_t n,
                 const uint8_t *ad, size_t adn, uint8_t *out) {
    uint8_t nonce[12];
    wg_nonce(counter, nonce);
    return chachapoly(1, key, nonce, pt, n, ad, adn, out);
}

int fl_aead_open(const uint8_t key[32], uint64_t counter, const uint8_t *ct, size_t n,
                 const uint8_t *ad, size_t adn, uint8_t *out) {
    uint8_t nonce[12];
    wg_nonce(counter, nonce);
    return chachapoly(0, key, nonce, ct, n, ad, adn, out);
}

/* ------------------------------------------------------------ HChaCha20 / XChaCha20-Poly1305 */

static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* HChaCha20 = words 0..3 and 12..15 of the ChaCha20 state after the 20
 * rounds, *without* the final feed-forward addition. OpenSSL's raw ChaCha20
 * ("chacha20", 16-byte IV = counter||nonce, i.e. state words 12..15) outputs
 * keystream = rounds(state) + state, so subtracting the known input words
 * recovers the HChaCha20 output. The 16-byte HChaCha20 nonce occupies words
 * 12..15 exactly, so it is passed as the IV unchanged. */
int fl_hchacha20(const uint8_t key[32], const uint8_t nonce16[16], uint8_t out[32]) {
    static const uint32_t SIGMA[4] = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };
    uint8_t zero[64] = {0}, ks[64];
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0;
    int ok = ctx && EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, key, nonce16) == 1 &&
             EVP_EncryptUpdate(ctx, ks, &len, zero, 64) == 1 && len == 64;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return -1;
    for (int i = 0; i < 4; i++) put_le32(out + 4 * i, le32(ks + 4 * i) - SIGMA[i]);
    for (int i = 0; i < 4; i++) put_le32(out + 16 + 4 * i, le32(ks + 48 + 4 * i) - le32(nonce16 + 4 * i));
    fl_secure_zero(ks, sizeof ks);
    return 0;
}

static int xaead(int enc, const uint8_t key[32], const uint8_t nonce[24], const uint8_t *in, size_t n,
                 const uint8_t *ad, size_t adn, uint8_t *out) {
    uint8_t sub[32], n12[12] = {0};
    if (fl_hchacha20(key, nonce, sub)) return -1;
    memcpy(n12 + 4, nonce + 16, 8);
    int rc = chachapoly(enc, sub, n12, in, n, ad, adn, out);
    fl_secure_zero(sub, sizeof sub);
    return rc;
}

int fl_xaead_seal(const uint8_t key[32], const uint8_t nonce[24], const uint8_t *pt, size_t n,
                  const uint8_t *ad, size_t adn, uint8_t *out) {
    return xaead(1, key, nonce, pt, n, ad, adn, out);
}

int fl_xaead_open(const uint8_t key[32], const uint8_t nonce[24], const uint8_t *ct, size_t n,
                  const uint8_t *ad, size_t adn, uint8_t *out) {
    return xaead(0, key, nonce, ct, n, ad, adn, out);
}

/* ------------------------------------------------------------ misc */

void fl_tai64n(uint64_t unix_sec, uint32_t nsec, uint8_t out[12]) {
    uint64_t s = 0x400000000000000aULL + unix_sec;
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(s >> (56 - 8 * i));
    for (int i = 0; i < 4; i++) out[8 + i] = (uint8_t)(nsec >> (24 - 8 * i));
}

void fl_tai64n_now(uint8_t out[12]) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    fl_tai64n((uint64_t)ts.tv_sec, (uint32_t)ts.tv_nsec, out);
}

int fl_ct_eq(const void *a, const void *b, size_t n) { return CRYPTO_memcmp(a, b, n) == 0; }
