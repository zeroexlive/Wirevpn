#include "fl_crypto.h"
#include "fl_util.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

static int digest(const EVP_MD *md, const void *p, size_t n, uint8_t *out) {
    unsigned int len = 0;
    return EVP_Digest(p, n, out, &len, md, NULL) == 1 ? 0 : -1;
}

int fl_md5(const void *p, size_t n, uint8_t out[16]) { return digest(EVP_md5(), p, n, out); }
int fl_sha1(const void *p, size_t n, uint8_t out[20]) { return digest(EVP_sha1(), p, n, out); }
int fl_sha256(const void *p, size_t n, uint8_t out[32]) { return digest(EVP_sha256(), p, n, out); }

int fl_hmac_sha256(const uint8_t *key, size_t klen, const void *p, size_t n, uint8_t out[32]) {
    unsigned int len = 0;
    static const uint8_t empty = 0;
    if (!HMAC(EVP_sha256(), klen ? key : &empty, (int)klen, p ? p : &empty, n, out, &len)) return -1;
    return len == 32 ? 0 : -1;
}

/* RFC 5869, written out (extract + expand) so it does not depend on the
 * provider's HKDF quirks with empty salt/info. */
int fl_hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
                   const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len) {
    uint8_t zero[32] = {0}, prk[32], t[32];
    if (out_len > 255 * 32) return -1;
    if (!salt || !salt_len) { salt = zero; salt_len = sizeof zero; }
    if (fl_hmac_sha256(salt, salt_len, ikm, ikm_len, prk)) return -1;
    size_t done = 0, tlen = 0;
    fl_buf blk = {0};
    for (uint8_t i = 1; done < out_len; i++) {
        blk.len = 0;
        if (fl_buf_append(&blk, t, tlen) || fl_buf_append(&blk, info, info_len) || fl_buf_append(&blk, &i, 1) ||
            fl_hmac_sha256(prk, sizeof prk, blk.data, blk.len, t)) {
            fl_buf_free(&blk);
            return -1;
        }
        tlen = 32;
        size_t take = out_len - done < 32 ? out_len - done : 32;
        memcpy(out + done, t, take);
        done += take;
    }
    fl_buf_free(&blk);
    fl_secure_zero(prk, sizeof prk);
    fl_secure_zero(t, sizeof t);
    return 0;
}

char *fl_password_encrypt(const char *plaintext) {
    static const char seed[] = "9007199254740991";
    uint8_t md5[16], sha1[20];
    char key[33], ivhex[41];
    if (!plaintext) return NULL;
    if (fl_md5(seed, sizeof seed - 1, md5)) return NULL;
    fl_hex_encode(md5, 16, key);           /* 32 ASCII bytes = AES-256 key */
    if (fl_sha1(key, 32, sha1)) return NULL;
    fl_hex_encode(sha1, 20, ivhex);        /* first 16 ASCII bytes = IV */

    size_t n = strlen(plaintext);
    uint8_t *ct = malloc(n + 32);
    char *hex = NULL;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0;
    if (!ct || !c) goto out;
    if (EVP_EncryptInit_ex(c, EVP_aes_256_cbc(), NULL, (const uint8_t *)key, (const uint8_t *)ivhex) != 1) goto out;
    if (EVP_EncryptUpdate(c, ct, &l1, (const uint8_t *)plaintext, (int)n) != 1) goto out;
    if (EVP_EncryptFinal_ex(c, ct + l1, &l2) != 1) goto out;
    hex = malloc((size_t)(l1 + l2) * 2 + 1);
    if (hex) fl_hex_encode(ct, (size_t)(l1 + l2), hex);
out:
    if (c) EVP_CIPHER_CTX_free(c);
    free(ct);
    return hex;
}

int fl_sign_derive_key(const uint8_t *root_secret, size_t root_len, const char *company_code,
                       const char *device_id, uint8_t key[32]) {
    if (!root_secret || !root_len || !company_code || !device_id) return -1;
    char *code = fl_strdup(company_code);
    if (!code) return -1;
    fl_trim_inplace(code);
    for (char *p = code; *p; p++) *p = (char)tolower((unsigned char)*p);
    fl_buf info = {0};
    int rc = fl_buf_printf(&info, "%s|%s", code, device_id);
    free(code);
    if (!rc) rc = fl_hkdf_sha256(root_secret, root_len, NULL, 0, (const uint8_t *)info.data, info.len, key, 32);
    fl_buf_free(&info);
    return rc;
}

uint8_t *fl_sign_canonical(uint64_t mask, const fl_sign_input *in, size_t *out_len) {
    fl_buf b = {0};
    uint8_t h[32];
    int has_body_hash = 0;
    if (in->body && in->body_len) {
        if (fl_sha256(in->body, in->body_len, h)) return NULL;
        has_body_hash = 1;
    }
    for (int bit = 1; bit <= 9; bit++) {
        if (!(mask & ((uint64_t)1 << bit))) continue;
        const char *s = NULL;
        switch (bit) {
        case 1: s = in->method; break;
        case 2: s = in->path; break;
        case 3: s = in->query; break;
        case 4: if (has_body_hash) fl_buf_append(&b, h, 32); continue;
        case 5: s = in->cookie; break;
        case 6: s = in->device_token; break;
        case 7: s = in->csrf_token; break;
        case 8: s = in->knock_token; break;
        case 9: s = in->jwt_token; break;
        }
        if (s && fl_buf_puts(&b, s)) { fl_buf_free(&b); return NULL; }
    }
    *out_len = b.len;
    return (uint8_t *)fl_buf_steal(&b);
}

static void pb_varint(fl_buf *b, uint64_t v) {
    do {
        uint8_t c = (uint8_t)(v & 0x7f);
        v >>= 7;
        if (v) c |= 0x80;
        fl_buf_append(b, &c, 1);
    } while (v);
}

char *fl_sign_encode_header(uint64_t mask, const uint8_t mac[32]) {
    fl_buf pb = {0}, out = {0};
    pb_varint(&pb, (1 << 3) | 0); pb_varint(&pb, FL_SIGN_ROOT_KEY_VERSION);
    /* field 2 (signing_key_salt) is empty and therefore omitted, as proto3 does */
    pb_varint(&pb, (3 << 3) | 0); pb_varint(&pb, mask);
    pb_varint(&pb, (4 << 3) | 2); pb_varint(&pb, 32); fl_buf_append(&pb, mac, 32);
    char *b64 = pb.data ? fl_base64_encode((const uint8_t *)pb.data, pb.len) : NULL;
    fl_buf_free(&pb);
    if (!b64) return NULL;
    fl_buf_printf(&out, "v1;%s", b64);
    free(b64);
    return fl_buf_steal(&out);
}

char *fl_sign_request(const uint8_t *root_secret, size_t root_len, const char *company_code,
                      const char *device_id, uint64_t mask, const fl_sign_input *in) {
    uint8_t key[32], mac[32];
    size_t clen = 0;
    if (fl_sign_derive_key(root_secret, root_len, company_code, device_id, key)) return NULL;
    uint8_t *canon = fl_sign_canonical(mask, in, &clen);
    char *hdr = NULL;
    if (canon && !fl_hmac_sha256(key, 32, canon, clen, mac)) hdr = fl_sign_encode_header(mask, mac);
    free(canon);
    fl_secure_zero(key, sizeof key);
    return hdr;
}

/* ------------------------------------------------------------ TLS pin */

char *fl_pin_from_public_key(const char *material) {
    if (!material || !*material) return NULL;
    while (*material == ' ' || *material == '\n' || *material == '\r' || *material == '\t') material++;
    if (!strncmp(material, "sha256//", 8)) return fl_strdup(material);
    BIO *bio = BIO_new_mem_buf(material, -1);
    if (!bio) return NULL;
    EVP_PKEY *pk = NULL;
    if (strstr(material, "BEGIN CERTIFICATE")) {
        X509 *x = PEM_read_bio_X509(bio, NULL, NULL, NULL);
        if (x) { pk = X509_get_pubkey(x); X509_free(x); }
    } else {
        pk = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    }
    BIO_free(bio);
    if (!pk) return NULL;
    unsigned char *der = NULL;
    int n = i2d_PUBKEY(pk, &der);
    EVP_PKEY_free(pk);
    if (n <= 0) return NULL;
    uint8_t h[32];
    char *out = NULL;
    if (!fl_sha256(der, (size_t)n, h)) {
        char *b64 = fl_base64_encode(h, 32);
        if (b64) {
            fl_buf b = {0};
            fl_buf_printf(&b, "sha256//%s", b64);
            out = fl_buf_steal(&b);
            free(b64);
        }
    }
    OPENSSL_free(der);
    return out;
}

/* ------------------------------------------------------------ PKCE */

static char *b64url(const uint8_t *p, size_t n) {
    char *s = fl_base64_encode(p, n);
    if (!s) return NULL;
    size_t j = 0;
    for (size_t i = 0; s[i]; i++) {
        char ch = s[i];
        if (ch == '=') continue;
        if (ch == '+') ch = '-';
        else if (ch == '/') ch = '_';
        s[j++] = ch;
    }
    s[j] = 0;
    return s;
}

char *fl_pkce_verifier(void) {
    uint8_t r[32];
    if (fl_random_bytes(r, sizeof r)) return NULL;
    return b64url(r, sizeof r);
}

char *fl_pkce_challenge(const char *verifier) {
    uint8_t h[32];
    if (!verifier || fl_sha256(verifier, strlen(verifier), h)) return NULL;
    return b64url(h, sizeof h);
}
