/* fl_crypto.h - password encryption and request signing (OpenSSL backed).
 * Behaviour per SPEC_CLIENT_API.md §5 and SPEC_VPN.md §2.4. */
#ifndef FL_CRYPTO_H
#define FL_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* digests: out must hold 16 / 20 / 32 bytes */
int fl_md5(const void *p, size_t n, uint8_t out[16]);
int fl_sha1(const void *p, size_t n, uint8_t out[20]);
int fl_sha256(const void *p, size_t n, uint8_t out[32]);
int fl_hmac_sha256(const uint8_t *key, size_t klen, const void *p, size_t n, uint8_t out[32]);
/* RFC 5869 HKDF-SHA256. Empty salt = HashLen zero bytes. 0 on success. */
int fl_hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
                   const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len);

/* FeiLian "aesEncryptIv" password transform used by /api/v1/login and friends:
 *   key = ASCII lower-hex of MD5("9007199254740991")   (32 bytes -> AES-256)
 *   iv  = first 16 ASCII chars of lower-hex SHA-1(key)
 *   out = lower-hex(AES-256-CBC-PKCS7(key, iv, plaintext))
 * Returns a malloc'd hex string or NULL. The caller trims the password first
 * (the official UI encrypts password.trim()). */
char *fl_password_encrypt(const char *plaintext);

/* ------------------------------------------------------------ signing */

/* Bits of `signing_input_params` (SPEC_VPN §2.4). Bit i selects item i. */
enum {
    FL_SIGN_METHOD       = 1 << 1,
    FL_SIGN_PATH         = 1 << 2,
    FL_SIGN_QUERY        = 1 << 3,
    FL_SIGN_BODY_SHA256  = 1 << 4,
    FL_SIGN_COOKIE       = 1 << 5,
    FL_SIGN_DEVICE_TOKEN = 1 << 6,
    FL_SIGN_CSRF         = 1 << 7,
    FL_SIGN_KNOCK_TOKEN  = 1 << 8,
    FL_SIGN_JWT          = 1 << 9
};
#define FL_SIGN_MASK_VPN_LIST 510u   /* corplink-rs default for /api/vpn/list */
#define FL_SIGN_MASK_VPN_CONN 542u   /* corplink-rs default for /vpn/conn */
#define FL_SIGN_ROOT_KEY_VERSION 1u

typedef struct fl_sign_input {
    const char *method;        /* "GET" / "POST" */
    const char *path;          /* URL path, e.g. "/api/vpn/list" */
    const char *query;         /* raw query without '?', may be NULL */
    const uint8_t *body;       /* may be NULL */
    size_t body_len;           /* 0 -> body item is empty (no hash) */
    const char *cookie;        /* Cookie header value exactly as sent */
    const char *device_token;  /* header values, may be NULL */
    const char *csrf_token;
    const char *knock_token;
    const char *jwt_token;
} fl_sign_input;

/* Derive the 32-byte signing key:
 *   HKDF-SHA256(secret=root_secret, salt=empty, info=lower(trim(company_code)) "|" device_id) */
int fl_sign_derive_key(const uint8_t *root_secret, size_t root_len, const char *company_code,
                       const char *device_id, uint8_t key[32]);

/* Build the canonical signed input for `mask` (malloc'd, *out_len set). */
uint8_t *fl_sign_canonical(uint64_t mask, const fl_sign_input *in, size_t *out_len);

/* Encode the header value "v1;" base64(protobuf HttpSignHeader{1:ver,3:mask,4:mac}). */
char *fl_sign_encode_header(uint64_t mask, const uint8_t mac[32]);

/* Full pipeline. Returns malloc'd header value or NULL on error. */
char *fl_sign_request(const uint8_t *root_secret, size_t root_len, const char *company_code,
                      const char *device_id, uint64_t mask, const fl_sign_input *in);


/* ------------------------------------------------------------ TLS pin / PKCE */

/* Turn the tenant `public_key` from /api/match into a libcurl pin string
 * ("sha256//<base64 SHA-256 of the DER SubjectPublicKeyInfo>").
 * Accepts: an existing "sha256//..." pin (returned as is), a PEM public key,
 * or a PEM certificate. The real format is [U] (SPEC_CLIENT_API §8).
 * Returns malloc'd pin or NULL when the material is not understood. */
char *fl_pin_from_public_key(const char *material);

/* RFC 7636 PKCE: 43-char base64url verifier, S256 challenge (malloc'd) */
char *fl_pkce_verifier(void);
char *fl_pkce_challenge(const char *verifier);

#endif
