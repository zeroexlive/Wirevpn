/* fl_api.h - tenant / discovery HTTP API (SPEC_CLIENT_API.md §2-4, SPEC_VPN.md §2).
 *
 * One fl_client wraps a config (tenant, device identity, cookie jar) and a
 * transport. Every request it sends is decorated the way the official
 * daemon decorates it (SPEC_VPN §2.1):
 *   - the base query parameters (language, timestamp, os, model, brand,
 *     client_source, app_version, build_number, os_version, os_release, soc),
 *     all taken from the SPOOFED identity of the selected OS profile (fl_spoof.h, config "spoof"),
 *   - User-Agent "CorpLink/%s (%s; %s %s; %s)" from the same spoofed identity,
 *   - Cookie from our own jar, csrf-token echoed from its cookie,
 *   - a `Sign` header when the path matches a signing rule and a root
 *     secret was supplied (config `sign_secret` / env CORPLINK_SIGN_SECRET).
 * Nothing here reads information about the real machine.
 *
 * Not thread-safe: one fl_client is used by one thread at a time (the UI
 * runs all calls on its worker thread). */
#ifndef FL_API_H
#define FL_API_H

#include <stddef.h>
#include <stdint.h>

#include "cJSON.h"
#include "fl_config.h"
#include "fl_http.h"

#define FL_MATCH_URL_PRIMARY  "https://corplink.isealsuite.com/api/match"
#define FL_MATCH_URL_FALLBACK "https://corplink.volcengine.cn/api/match"
#define FL_LOGIN_SCENE        "feilian"
#define FL_SIGN_SECRET_ENV    "CORPLINK_SIGN_SECRET"

/* envelope / client-side codes (SPEC_CLIENT_API §3) */
enum {
    FL_OK                 = 0,
    FL_ERR_TRANSPORT      = -1001,   /* network / TLS failure (same code the official UI uses) */
    FL_ERR_HTTP           = -1002,   /* non-2xx without a JSON envelope */
    FL_ERR_PARSE          = -1003,   /* 2xx but body is not JSON */
    FL_ERR_STATE          = -1004,   /* client misuse (no tenant configured, ...) */
    FL_CODE_SESSION_INVALID = 101,
    FL_CODE_WRONG_CODE    = 1005,
    FL_CODE_VPN_NEEDS_MFA = 3002,
    FL_CODE_SIGN_MISSING  = 11020003
};

typedef struct fl_resp {
    long http_status;   /* 0 on transport failure */
    int code;           /* envelope code, or one of FL_ERR_* */
    char *message;      /* envelope message or transport error text (never NULL after a call) */
    char *action;       /* envelope action, may be NULL */
    cJSON *root;        /* parsed body (owned), may be NULL */
    cJSON *data;        /* root.data (borrowed) */
} fl_resp;

void fl_resp_free(fl_resp *r);

typedef long long (*fl_clock_fn)(void *user);

typedef struct fl_client {
    fl_config *cfg;               /* borrowed */
    fl_transport tr;
    uint8_t sign_secret[256];
    size_t sign_secret_len;       /* 0 = no secret: signing rules are skipped */
    fl_clock_fn clock;            /* NULL -> time(NULL) */
    void *clock_user;
    int autosave;                 /* save cfg after cookie / session changes */
    char warn[256];               /* last non-fatal warning (e.g. unsigned request) */
    char *pkce_verifier;          /* per-session PKCE verifier (SSO login) */
} fl_client;

void fl_client_init(fl_client *c, fl_config *cfg, fl_transport tr);
void fl_client_free(fl_client *c);

/* Load the signing root secret: env CORPLINK_SIGN_SECRET wins over config
 * `sign_secret`. Accepted forms: "base64:<b64>", "hex:<hex>", or raw text.
 * Returns 1 when a secret is loaded, 0 when none was given, -1 when malformed. */
int  fl_client_load_sign_secret(fl_client *c);
/* direct setter (tests); n=0 clears */
void fl_client_set_sign_secret(fl_client *c, const uint8_t *s, size_t n);

/* "now" in server time (local clock + offset learned from Date headers) */
long long fl_client_now(const fl_client *c);

/* User-Agent built from the spoofed identity (malloc'd) */
char *fl_client_user_agent(const fl_config *cfg);
/* base query string, keys sorted like Go's url.Values.Encode (malloc'd) */
char *fl_client_base_query(const fl_client *c);

/* signing-rule lookup for a URL path: server rules from config if any,
 * otherwise the local defaults (/api/vpn/list 510, /vpn/conn 542).
 * Returns 1 and sets *mask when the path must be signed. */
int  fl_sign_rule_lookup(const fl_config *cfg, const char *path, uint64_t *mask);

/* ------------------------------------------------------------ generic call */

typedef struct fl_kv { const char *k, *v; } fl_kv;

/* Which query parameters decorate a request.
 * F3: the login family follows the user's reference client
 * (github.com/zeroexlive/Vpn, tested against a live tenant): 3.2.16's
 * /api/login/setting and /api/v1/login take NO query parameters, the login
 * MFA calls take only os/os_version, /api/match only language. F1 sent the
 * full daemon set everywhere (SPEC_VPN §2.1); that is kept for the VPN list,
 * node, logout and info endpoints. */
typedef enum fl_query_style {
    FL_Q_BASE = 0,   /* full base set of the selected OS profile + timestamp */
    FL_Q_NONE,       /* no base parameters (only `extra`) */
    FL_Q_OS,         /* os + os_version */
    FL_Q_LANG        /* language */
} fl_query_style;

typedef enum fl_host_kind {
    FL_HOST_TENANT = 0,   /* path relative to cfg->company.domain */
    FL_HOST_ABSOLUTE,     /* path is a full URL (discovery) */
    FL_HOST_NODE          /* path is a full VPN node URL https://ip:api_port/...: shares the tenant
                             cookie jar, sends jwt-token = cookie vpn-token, node TLS mode */
} fl_host_kind;

/* Send one API request. `extra` query pairs are merged with the base params.
 * `body` (may be NULL) is serialised as JSON and sent with POST.
 * Always fills `out` (out->code tells the outcome). Returns out->code. */
int fl_api_call(fl_client *c, const char *method, fl_host_kind kind, const char *path,
                const fl_kv *extra, int extra_n, const cJSON *body, fl_resp *out);
/* same with an explicit query style */
int fl_api_call_q(fl_client *c, const char *method, fl_host_kind kind, const char *path, fl_query_style qs,
                  const fl_kv *extra, int extra_n, const cJSON *body, fl_resp *out);

/* ------------------------------------------------------------ discovery */

/* POST /api/match {code} on the primary host, falling back to the
 * volcengine host (or cfg->match_url when set). `input` is "<code>" or
 * "<code>/<unit_union_id>". On success the tenant info is stored in
 * cfg->company (and saved when autosave). */
int fl_api_match(fl_client *c, const char *input, fl_resp *out);
/* GET /api/info/ping */
int fl_api_ping(fl_client *c, fl_resp *out);

/* ------------------------------------------------------------ login */

int fl_api_login_setting(fl_client *c, fl_resp *out);
/* POST /api/v1/login {login_scene, account_type, account, password:aes}, no query.
 * account_type: email (default, the primary path)|userid|mobile for FeiLian,
 * "ldap" or "radius". NULL -> "email". */
int fl_api_login_password(fl_client *c, const char *account_type, const char *account,
                          const char *password, fl_resp *out);
/* POST /api/v1/login/send {account, login_scene, account_type, login_type} */
int fl_api_login_send(fl_client *c, const char *channel, const char *account, fl_resp *out);
/* POST /api/v1/login/verify {login_scene, account_type, login_type, account, code} */
int fl_api_login_verify(fl_client *c, const char *account_type, const char *login_type,
                        const char *account, const char *code, fl_resp *out);
/* POST /api/v1/login/mfa/send {mfa_type, login_scene, account} */
int fl_api_mfa_send(fl_client *c, const char *mfa_type, const char *account, fl_resp *out);
/* POST /api/v1/login/mfa/verify {mfa_type, login_scene, account, code}
 * (mfa_type "password": password=aes(code), code="") */
int fl_api_mfa_verify(fl_client *c, const char *mfa_type, const char *account, const char *code,
                      fl_resp *out);
/* GET /api/mfa/type?os=&os_version= : MFA types the tenant offers */
int fl_api_mfa_types(fl_client *c, fl_resp *out);
/* VPN-connect MFA (reference client, 3.2.16 desktop store): verify the code
 * FIRST, then connect. POST /api/mfa/code/verify {mfa_scene:"vpn", code, code_type} */
int fl_api_vpn_mfa_verify(fl_client *c, const char *code, const char *code_type, fl_resp *out);
/* POST /api/mfa/code/send {mfa_scene:"vpn", code_type} (email / mobile) */
int fl_api_vpn_mfa_send(fl_client *c, const char *code_type, fl_resp *out);
/* POST /api/v1/login/select {select_uid, login_scene} */
int fl_api_login_select(fl_client *c, const char *select_uid, fl_resp *out);
/* POST /api/v1/login/skip {action:"ChangeInitPassword"} */
int fl_api_login_skip(fl_client *c, fl_resp *out);
/* POST /api/v1/login/password/reset {<fields>, password:aes(new)}; fields may be NULL */
int fl_api_password_reset(fl_client *c, const cJSON *fields, const char *new_password, fl_resp *out);
/* POST /api/v1/login/radius/challenge {<fields>, username, login_scene} */
int fl_api_radius_challenge(fl_client *c, const cJSON *fields, const char *username, fl_resp *out);
/* QR-code login: GET /api/login/token, then poll
 * GET /api/login/token/check?token=<t>&login_scene=feilian.
 * The token reply carries the token and scan_code_login_url (schema [U]:
 * parsed tolerantly in fl_login.c). No base query parameters, like the
 * rest of the login family. */
int fl_api_qr_token(fl_client *c, fl_resp *out);
int fl_api_qr_check(fl_client *c, const char *token, fl_resp *out);
/* Third-party SSO (PKCE S256): GET /api/tpslogin/link?code_challenge=<c>
 * (plus alias_key when given) -> {login_url, token, ...}; poll
 * POST /api/tpslogin/token/check {token}; or complete a
 * corplink://login/callback via POST /api/tpslogin/device/callback
 * {code, state, alias_key, code_verifier}. */
int fl_api_sso_link(fl_client *c, const char *alias_key, const char *code_challenge, fl_resp *out);
int fl_api_sso_token_check(fl_client *c, const char *token, fl_resp *out);
int fl_api_sso_callback(fl_client *c, const char *code, const char *state,
                        const char *alias_key, const char *code_verifier, fl_resp *out);
/* EULA / agreements (schema [U], parsed tolerantly in fl_login.c):
 * GET /api/v1/config/agreement, GET /api/v2/agreement/signlist,
 * POST /api/v2/agreement/sign with a caller-built body. Base query
 * parameters, like /api/v1/config/client. */
int fl_api_agreement_config(fl_client *c, fl_resp *out);
int fl_api_agreement_signlist(fl_client *c, fl_resp *out);
int fl_api_agreement_sign(fl_client *c, const cJSON *body, fl_resp *out);
/* GET /api/v1/config/client: picks up signing_config rules into cfg */
int fl_api_client_config(fl_client *c, fl_resp *out);
/* GET /api/logout?logout_all=false&code=<corp code>; clears the local session */
int fl_api_logout(fl_client *c, fl_resp *out);

/* ------------------------------------------------------------ VPN list */

typedef struct fl_vpn_node {
    int id;
    char *name, *display_name, *icon, *ip, *tag_name;
    int vpn_port, api_port;
    int protocol_mode;   /* 0 udp, 1 tcp, 2 auto (server value) */
    int mode;            /* 0 all, 1 split, 2 full */
    int timeout;
    int exclude;
    int dedicated;
} fl_vpn_node;

typedef struct fl_vpn_list {
    fl_vpn_node *nodes;
    int count;
} fl_vpn_list;

void fl_vpn_list_free(fl_vpn_list *l);
/* GET /api/vpn/list?<base params> (signed per rule). */
int fl_api_vpn_list(fl_client *c, fl_vpn_list *list, fl_resp *out);

/* ------------------------------------------------------------ helpers */

/* JSON accessors tolerant of the server sending numbers as strings */
const char *fl_json_str(const cJSON *o, const char *key);   /* NULL when absent/not string */
int  fl_json_int(const cJSON *o, const char *key, int def);
int  fl_json_bool(const cJSON *o, const char *key, int def);

#endif
