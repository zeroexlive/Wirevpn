/* Known-answer tests. Expected values were produced independently of this
 * code by tests/ref/kat_ref.py (Python stdlib + the openssl CLI) and are
 * also cross-checked at test time by the `vectors_ref` ctest. */
#include "test.h"
#include "fl_crypto.h"
#include "fl_util.h"
#include "fl_api.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- shared sign inputs (must match tests/ref/kat_ref.py) */
#define DEV "0123456789abcdef0123456789abcdef"
#define COMPANY " ACME-Corp "
static const char TEST_SECRET[] = "feilian-c-test-secret";
static const char CONN_BODY[] = "{\"public_key\":\"AAAA\",\"mode\":\"Split\"}";

static fl_sign_input list_in(void) {
    fl_sign_input s = {0};
    s.method = "GET";
    s.path = "/api/vpn/list";
    s.query = "app_version=3.2.16&os=Windows&timestamp=1700000000";
    s.cookie = "csrf-token=tok123; device_id=" DEV;
    s.csrf_token = "tok123";
    return s;
}

static fl_sign_input conn_in(void) {
    fl_sign_input s = {0};
    s.method = "POST";
    s.path = "/vpn/conn";
    s.query = "os=Windows&timestamp=1700000000";
    s.body = (const uint8_t *)CONN_BODY;
    s.body_len = strlen(CONN_BODY);
    s.cookie = "vpn-token=jwtABC";
    s.csrf_token = "tok123";
    s.jwt_token = "jwtABC";
    return s;
}

static char *hexdup(const uint8_t *p, size_t n) {
    char *h = malloc(2 * n + 1);
    fl_hex_encode(p, n, h);
    return h;
}

static char *pw(const char *s) { return fl_password_encrypt(s); }

void suite_crypto(void) {
    uint8_t d[32];
    char hex[65];
    fl_md5("abc", 3, d); fl_hex_encode(d, 16, hex);
    CHECK_STR(hex, "900150983cd24fb0d6963f7d28e17f72");
    fl_sha1("abc", 3, d); fl_hex_encode(d, 20, hex);
    CHECK_STR(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");
    fl_sha256("abc", 3, d); fl_hex_encode(d, 32, hex);
    CHECK_STR(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    /* password transform (aesEncryptIv): reference = openssl enc -aes-256-cbc */
    char *e;
    e = pw("P@ssw0rd!");        CHECK_STR(e, "f7b8016a18ada0f74f57ed999e14b971"); free(e);
    e = pw("");                 CHECK_STR(e, "ddb040db3f7e4cb28538d702c1846c5d"); free(e);
    e = pw("hello world 1234"); CHECK_STR(e, "be22edcf652e86e5e292fef4345d91b71da28b298ffa651ed13c9a43e05f5d44"); free(e);
    e = pw("Abc123456");        CHECK_STR(e, "4d02294fe25bcb2432d7fb666ad46b00"); free(e);

    /* HKDF RFC 5869 test case 1 */
    uint8_t ikm[22], salt[13], info[10], okm[42];
    memset(ikm, 0x0b, sizeof ikm);
    for (int i = 0; i < 13; i++) salt[i] = (uint8_t)i;
    for (int i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
    CHECK_INT(fl_hkdf_sha256(ikm, sizeof ikm, salt, sizeof salt, info, sizeof info, okm, sizeof okm), 0);
    char *h = hexdup(okm, sizeof okm);
    CHECK_STR(h, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    free(h);

    /* PKCE: RFC 7636 appendix B */
    char *ch = fl_pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    CHECK_STR(ch, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    free(ch);
    char *v = fl_pkce_verifier();
    CHECK(v && strlen(v) == 43);
    free(v);

    /* key pin from a PEM public key; expected from
     * `openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64` */
    const char *pem =
        "-----BEGIN PUBLIC KEY-----\n"
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEb5Ab7IRiFwvdj1NyyIY60vl2RpuQ\n"
        "XssaC6UxZZYL2UuBpYQJYTYuyymMWZhKFx36pQPFHz7X+Q28gUKGiODcPA==\n"
        "-----END PUBLIC KEY-----\n";
    char *pin = fl_pin_from_public_key(pem);
    CHECK_STR(pin, "sha256//Nw7OuxD6DT5iCVtsA2zsfKl34jdsbCpp6Pf4ZUfXrDc=");
    free(pin);
    pin = fl_pin_from_public_key("sha256//abc=");
    CHECK_STR(pin, "sha256//abc=");
    free(pin);
    CHECK(fl_pin_from_public_key("not a key") == NULL);
}

void suite_sign(void) {
    /* mask bit layout */
    CHECK_INT(FL_SIGN_METHOD | FL_SIGN_PATH | FL_SIGN_QUERY | FL_SIGN_BODY_SHA256 | FL_SIGN_COOKIE |
              FL_SIGN_DEVICE_TOKEN | FL_SIGN_CSRF | FL_SIGN_KNOCK_TOKEN, 510);
    CHECK_INT(FL_SIGN_METHOD | FL_SIGN_PATH | FL_SIGN_QUERY | FL_SIGN_BODY_SHA256 | FL_SIGN_JWT, 542);

    /* canonical inputs */
    fl_sign_input li = list_in(), ci = conn_in();
    size_t n = 0;
    uint8_t *c = fl_sign_canonical(510, &li, &n);
    char *h = hexdup(c, n);
    CHECK_STR(h, "4745542f6170692f76706e2f6c6973746170705f76657273696f6e3d332e322e3136266f733d57696e646f77732674696d6573"
                 "74616d703d31373030303030303030637372662d746f6b656e3d746f6b3132333b206465766963655f69643d303132333435"
                 "3637383961626364656630313233343536373839616263646566746f6b313233");
    free(h); free(c);
    c = fl_sign_canonical(542, &ci, &n);
    h = hexdup(c, n);
    CHECK_STR(h, "504f53542f76706e2f636f6e6e6f733d57696e646f77732674696d657374616d703d313730303030303030306002"
                 "3b2abbf92f13c9d6df69151968f3d8fd088b4a92807eeb46e696d0be6d646a7774414243");
    free(h); free(c);

    /* full pipeline with the TEST secret (always runs) */
    const uint8_t *s = (const uint8_t *)TEST_SECRET;
    size_t sl = strlen(TEST_SECRET);
    char *hdr = fl_sign_request(s, sl, COMPANY, DEV, 510, &li);
    CHECK_STR(hdr, "v1;CAEY/gMiIL4Y3pGAQXHD1yp2I0PIizwuIqA1vwe86Upxg2oLs7mc");
    free(hdr);
    hdr = fl_sign_request(s, sl, COMPANY, DEV, 542, &ci);
    CHECK_STR(hdr, "v1;CAEYngQiIPVJNRX3n+GqTI7XI2vnE/ZuumEouSt6VOvv0HL8TquY");
    free(hdr);
    /* company code is trimmed + lower-cased before HKDF */
    char *a = fl_sign_request(s, sl, "acme-corp", DEV, 510, &li);
    char *b = fl_sign_request(s, sl, COMPANY, DEV, 510, &li);
    CHECK_STR(a, b);
    free(a); free(b);

    /* header shape of the vector recorded in phase F1 notes
     * (v1;CAEY/gMiIHzhy...): field1=1, field3=510, field4 = 32-byte MAC.
     * Its inputs were not recorded, so only the wire shape is asserted. */
    uint8_t raw[64];
    long rl = fl_base64_decode("CAEY/gMiIHzhyTwasxEpllqpOLpOAtDbpvTFYg7jnhAtq7+FHjI0", raw, sizeof raw);
    CHECK_INT(rl, 39);
    static const uint8_t pfx[] = { 0x08, 0x01, 0x18, 0xfe, 0x03, 0x22, 0x20 };
    CHECK(rl >= 7 && !memcmp(raw, pfx, sizeof pfx));
    uint8_t mac[32];
    memcpy(mac, raw + 7, 32);
    char *re = fl_sign_encode_header(510, mac);
    CHECK_STR(re, "v1;CAEY/gMiIHzhyTwasxEpllqpOLpOAtDbpvTFYg7jnhAtq7+FHjI0");
    free(re);

    /* rule lookup: local defaults, then server rules */
    fl_config cfg;
    fl_config_init(&cfg);
    uint64_t m = 0;
    CHECK(fl_sign_rule_lookup(&cfg, "/api/vpn/list", &m) && m == 510);
    CHECK(fl_sign_rule_lookup(&cfg, "/vpn/conn", &m) && m == 542);
    CHECK(!fl_sign_rule_lookup(&cfg, "/api/v1/login", &m));
    fl_sign_rule r[2] = { { "/api/v1/*", 1022, 1 }, { "/api/vpn/list", 0, 0 } };
    fl_config_set_rules(&cfg, r, 2);
    CHECK(fl_sign_rule_lookup(&cfg, "/api/v1/login", &m) && m == 1022);
    CHECK(!fl_sign_rule_lookup(&cfg, "/api/vpn/list", &m));
    cfg.server_signing_enabled = 0;
    CHECK(!fl_sign_rule_lookup(&cfg, "/api/v1/login", &m));
    fl_config_free(&cfg);
}

void print_vectors(void) {
    static const char *P[][2] = { { "pw_P@ssw0rd!", "P@ssw0rd!" }, { "pw_empty", "" },
                                  { "pw_16bytes", "hello world 1234" }, { "pw_Abc123456", "Abc123456" } };
    for (size_t i = 0; i < sizeof P / sizeof P[0]; i++) {
        char *e = fl_password_encrypt(P[i][1]);
        printf("%s=%s\n", P[i][0], e);
        free(e);
    }
    uint8_t ikm[22], salt[13], info[10], okm[42];
    memset(ikm, 0x0b, sizeof ikm);
    for (int i = 0; i < 13; i++) salt[i] = (uint8_t)i;
    for (int i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
    fl_hkdf_sha256(ikm, sizeof ikm, salt, sizeof salt, info, sizeof info, okm, sizeof okm);
    char *h = hexdup(okm, sizeof okm);
    printf("hkdf_rfc5869_case1=%s\n", h);
    free(h);
    fl_sign_input li = list_in(), ci = conn_in();
    size_t n;
    uint8_t *c = fl_sign_canonical(510, &li, &n);
    h = hexdup(c, n); printf("canon_510_hex=%s\n", h); free(h); free(c);
    c = fl_sign_canonical(542, &ci, &n);
    h = hexdup(c, n); printf("canon_542_hex=%s\n", h); free(h); free(c);
    const uint8_t *s = (const uint8_t *)TEST_SECRET;
    char *hdr = fl_sign_request(s, strlen(TEST_SECRET), COMPANY, DEV, 510, &li);
    printf("sign_test_510=%s\n", hdr); free(hdr);
    hdr = fl_sign_request(s, strlen(TEST_SECRET), COMPANY, DEV, 542, &ci);
    printf("sign_test_542=%s\n", hdr); free(hdr);
}

/* real secret from env CORPLINK_SIGN_SECRET, loaded through the same code
 * path the client uses (fl_client_load_sign_secret) */
int print_sign_real(void) {
    fl_config cfg;
    fl_config_init(&cfg);
    fl_client c;
    fl_transport none = { 0 };
    fl_client_init(&c, &cfg, none);
    if (fl_client_load_sign_secret(&c) != 1) {
        fprintf(stderr, "CORPLINK_SIGN_SECRET missing or malformed\n");
        fl_config_free(&cfg);
        return 77;
    }
    fl_sign_input li = list_in(), ci = conn_in();
    char *a = fl_sign_request(c.sign_secret, c.sign_secret_len, COMPANY, DEV, 510, &li);
    char *b = fl_sign_request(c.sign_secret, c.sign_secret_len, COMPANY, DEV, 542, &ci);
    printf("sign_real_510=%s\nsign_real_542=%s\n", a, b);
    free(a); free(b);
    fl_client_free(&c);
    fl_config_free(&cfg);
    return 0;
}

void suite_util(void) {
    char *b = fl_base64_encode((const uint8_t *)"foobar", 6);
    CHECK_STR(b, "Zm9vYmFy");
    free(b);
    uint8_t out[16];
    CHECK_INT(fl_base64_decode("Zm9vYg==", out, sizeof out), 4);
    CHECK(!memcmp(out, "foob", 4));
    CHECK_INT(fl_hex_decode("00ff10", out, sizeof out), 3);
    CHECK(out[1] == 0xff);
    CHECK_INT(fl_hex_decode("0g", out, sizeof out), -1);
    char *q = fl_url_query_escape("a b&c=d/é");
    CHECK_STR(q, "a+b%26c%3Dd%2F%C3%A9");
    free(q);
    char s[] = "  x y \t";
    fl_trim_inplace(s);
    CHECK_STR(s, "x y");
    char *host, *path, *query;
    fl_url_split("https://User@VPN.Example.com:8443/api/x?y=1#f", &host, &path, &query);
    CHECK_STR(host, "vpn.example.com"); CHECK_STR(path, "/api/x"); CHECK_STR(query, "y=1");
    free(host); free(path); free(query);
    fl_url_split("https://[fd00::1]:443", &host, &path, &query);
    CHECK_STR(host, "fd00::1"); CHECK_STR(path, "/"); CHECK_STR(query, "");
    free(host); free(path); free(query);
    CHECK_INT(fl_parse_http_date("Wed, 21 Oct 2015 07:28:00 GMT"), 1445412480LL);
    CHECK_INT(fl_parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"), 784111777LL);
}

void suite_cookies(void) {
    fl_cookie_jar j = {0};
    time_t now = 1700000000;
    fl_jar_set_from_header(&j, "vpn.example.com", "/api/v1/login", "csrf-token=abc; Path=/; HttpOnly", now);
    fl_jar_set_from_header(&j, "vpn.example.com", "/api/v1/login", "vpn-token=\"jwt1\"; Domain=.example.com; Path=/; Max-Age=60", now);
    fl_jar_set_from_header(&j, "vpn.example.com", "/api/v1/login", "scoped=1", now);   /* default path /api/v1 */
    CHECK_STR(fl_jar_get(&j, "vpn.example.com", "csrf-token"), "abc");
    CHECK_STR(fl_jar_get(&j, "node.example.com", "vpn-token"), "jwt1");
    CHECK(fl_jar_get(&j, "node.example.com", "csrf-token") == NULL);   /* host-only */
    char *h = fl_jar_header(&j, "vpn.example.com", "/api/vpn/list", NULL, now);
    CHECK_STR(h, "csrf-token=abc; vpn-token=jwt1");
    free(h);
    h = fl_jar_header(&j, "vpn.example.com", "/api/v1/x", NULL, now);
    CHECK_STR(h, "csrf-token=abc; vpn-token=jwt1; scoped=1");
    free(h);
    h = fl_jar_header(&j, "vpn.example.com", "/", NULL, now + 61);   /* vpn-token expired */
    CHECK_STR(h, "csrf-token=abc");
    free(h);
    /* node IP shares the tenant jar via also_host */
    h = fl_jar_header(&j, "10.0.0.1", "/vpn/conn", "vpn.example.com", now);
    CHECK_STR(h, "csrf-token=abc; vpn-token=jwt1; scoped=1");
    free(h);
    fl_jar_set_from_header(&j, "vpn.example.com", "/", "csrf-token=; Max-Age=0", now);
    CHECK(fl_jar_get(&j, "vpn.example.com", "csrf-token") == NULL);
    fl_jar_free(&j);

    /* auth cookies set without Path (from /api/v1/login) must still reach
     * /api/info/ping and /api/vpn/list, or a saved session cannot resume */
    fl_cookie_jar j2 = {0};
    fl_jar_set_from_header(&j2, "vpn.example.com", "/api/v1/login", "vpn-token=jwt2", now);
    h = fl_jar_header(&j2, "vpn.example.com", "/api/info/ping", NULL, now);
    CHECK_STR(h, "vpn-token=jwt2");
    free(h);
    fl_jar_free(&j2);
}
