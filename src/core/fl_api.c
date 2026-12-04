/* fl_api.c - tenant / discovery HTTP API. See fl_api.h. */
#include "fl_api.h"
#include "fl_crypto.h"
#include "fl_spoof.h"
#include "fl_upstream.h"
#include "fl_util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ------------------------------------------------------------ JSON helpers */

const char *fl_json_str(const cJSON *o, const char *key) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    return cJSON_IsString(v) ? v->valuestring : NULL;
}

int fl_json_int(const cJSON *o, const char *key, int def) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    if (cJSON_IsNumber(v)) return v->valueint;
    if (cJSON_IsString(v) && v->valuestring[0]) {
        char *end = NULL;
        long n = strtol(v->valuestring, &end, 10);
        if (end && !*end) return (int)n;
    }
    if (cJSON_IsBool(v)) return cJSON_IsTrue(v);
    return def;
}

int fl_json_bool(const cJSON *o, const char *key, int def) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    if (cJSON_IsBool(v)) return cJSON_IsTrue(v);
    if (cJSON_IsNumber(v)) return v->valueint != 0;
    if (cJSON_IsString(v)) return !strcmp(v->valuestring, "true") || !strcmp(v->valuestring, "1");
    return def;
}

void fl_resp_free(fl_resp *r) {
    if (!r) return;
    free(r->message);
    free(r->action);
    cJSON_Delete(r->root);
    memset(r, 0, sizeof *r);
}

static void resp_fail(fl_resp *r, int code, const char *fmt, const char *arg) {
    char buf[300];
    snprintf(buf, sizeof buf, fmt, arg ? arg : "");
    r->code = code;
    fl_set_str(&r->message, buf);
}

/* ------------------------------------------------------------ client */

void fl_client_init(fl_client *c, fl_config *cfg, fl_transport tr) {
    memset(c, 0, sizeof *c);
    c->cfg = cfg;
    c->tr = tr;
}

void fl_client_free(fl_client *c) {
    fl_secure_zero(c->sign_secret, sizeof c->sign_secret);
    free(c->pkce_verifier);
    memset(c, 0, sizeof *c);
}

void fl_client_set_sign_secret(fl_client *c, const uint8_t *s, size_t n) {
    fl_secure_zero(c->sign_secret, sizeof c->sign_secret);
    c->sign_secret_len = 0;
    if (!s || !n || n > sizeof c->sign_secret) return;
    memcpy(c->sign_secret, s, n);
    c->sign_secret_len = n;
}

int fl_client_load_sign_secret(fl_client *c) {
    const char *src = getenv(FL_SIGN_SECRET_ENV);
    if (!src || !*src) src = c->cfg ? c->cfg->sign_secret : NULL;
    fl_client_set_sign_secret(c, NULL, 0);
    if (!src || !*src) return 0;
    uint8_t tmp[256];
    long n;
    if (!strncmp(src, "base64:", 7)) n = fl_base64_decode(src + 7, tmp, sizeof tmp);
    else if (!strncmp(src, "hex:", 4)) n = fl_hex_decode(src + 4, tmp, sizeof tmp);
    else {
        size_t l = strlen(src);
        n = l <= sizeof tmp ? (long)l : -1;
        if (n > 0) memcpy(tmp, src, l);
    }
    if (n <= 0) { fl_secure_zero(tmp, sizeof tmp); return -1; }
    fl_client_set_sign_secret(c, tmp, (size_t)n);
    fl_secure_zero(tmp, sizeof tmp);
    return 1;
}

long long fl_client_now(const fl_client *c) {
    long long t = c->clock ? c->clock(c->clock_user) : (long long)time(NULL);
    return t + (c->cfg ? c->cfg->server_time_offset : 0);
}

char *fl_client_user_agent(const fl_config *cfg) {
    fl_buf b = {0};
    fl_buf_printf(&b, FL_SPOOF_UA_FORMAT, fl_spoof_get(cfg, "ua_app_version"), fl_spoof_get(cfg, "ua_platform"),
                  fl_spoof_get(cfg, "ua_os_name"), fl_spoof_get(cfg, "os_version"), fl_spoof_get(cfg, "language"));
    return fl_buf_steal(&b);
}

typedef struct qpair { const char *k; char *v; } qpair;

static int qcmp(const void *a, const void *b) {
    return strcmp(((const qpair *)a)->k, ((const qpair *)b)->k);
}

/* Build a query string from the base params of `qs` + extra, sorted by key
 * (Go url.Values.Encode order). Extra keys override base keys.
 * Base sets:
 *   desktop profiles (Windows/macOS): the daemon's getBaseParameters set
 *     (SPEC_VPN §2.1): app_version brand build_number client_source language
 *     model os os_release os_version soc timestamp
 *   Android profile: the Android 3.2.16 HttpsClientUtil set the user's
 *     reference client sends: app_version brand build_number client_source
 *     language model os os_version os_version_patch timestamp */
static char *build_query(const fl_client *c, fl_query_style qs, const fl_kv *extra, int extra_n) {
    static const char *DESKTOP_KEYS[] = { "app_version", "brand", "build_number", "client_source", "language",
                                          "model", "os", "os_release", "os_version", "soc" };
    static const char *ANDROID_KEYS[] = { "app_version", "brand", "build_number", "client_source", "language",
                                          "model", "os", "os_version", "os_version_patch" };
    static const char *OS_KEYS[] = { "os", "os_version" };
    static const char *LANG_KEYS[] = { "language" };
    const fl_spoof_profile *prof = fl_spoof_profile_get((fl_os_kind)fl_config_os(c->cfg));
    const char **keys = NULL;
    size_t nk = 0;
    int ts_too = 0;
    switch (qs) {
    case FL_Q_BASE:
        if (prof->android_query) { keys = ANDROID_KEYS; nk = FL_ARRAY_LEN(ANDROID_KEYS); }
        else { keys = DESKTOP_KEYS; nk = FL_ARRAY_LEN(DESKTOP_KEYS); }
        ts_too = 1;
        break;
    case FL_Q_OS: keys = OS_KEYS; nk = FL_ARRAY_LEN(OS_KEYS); break;
    case FL_Q_LANG: keys = LANG_KEYS; nk = FL_ARRAY_LEN(LANG_KEYS); break;
    case FL_Q_NONE: break;
    }
    qpair q[64];
    int n = 0;
    char ts[32];
    for (size_t i = 0; i < nk; i++) {
        q[n].k = keys[i];
        q[n].v = fl_strdup(fl_spoof_get(c->cfg, keys[i]));
        n++;
    }
    if (ts_too) {
        snprintf(ts, sizeof ts, "%lld", fl_client_now(c));
        q[n].k = "timestamp";
        q[n].v = fl_strdup(ts);
        n++;
    }
    for (int i = 0; i < extra_n && n < (int)FL_ARRAY_LEN(q); i++) {
        int j;
        for (j = 0; j < n; j++)
            if (!strcmp(q[j].k, extra[i].k)) break;
        if (j < n) { fl_set_str(&q[j].v, extra[i].v ? extra[i].v : ""); continue; }
        q[n].k = extra[i].k;
        q[n].v = fl_strdup(extra[i].v ? extra[i].v : "");
        n++;
    }
    qsort(q, (size_t)n, sizeof q[0], qcmp);
    fl_buf b = {0};
    for (int i = 0; i < n; i++) {
        char *ek = fl_url_query_escape(q[i].k);
        char *ev = fl_url_query_escape(q[i].v);
        fl_buf_printf(&b, "%s%s=%s", i ? "&" : "", ek, ev);
        free(ek);
        free(ev);
        free(q[i].v);
    }
    if (!b.data) fl_buf_puts(&b, "");
    return fl_buf_steal(&b);
}

char *fl_client_base_query(const fl_client *c) { return build_query(c, FL_Q_BASE, NULL, 0); }

/* ------------------------------------------------------------ signing rules */

static int rule_match(const char *pattern, const char *path) {
    size_t n = strlen(pattern);
    if (n && pattern[n - 1] == '*') return strncmp(pattern, path, n - 1) == 0;
    return strcmp(pattern, path) == 0;
}

int fl_sign_rule_lookup(const fl_config *cfg, const char *path, uint64_t *mask) {
    if (!path) return 0;
    if (cfg && cfg->server_signing_enabled == 0) return 0;      /* server said: signing off */
    if (cfg && cfg->rule_count > 0) {
        for (int i = 0; i < cfg->rule_count; i++) {
            if (!cfg->rules[i].url || !rule_match(cfg->rules[i].url, path)) continue;
            if (!cfg->rules[i].enable) return 0;
            *mask = cfg->rules[i].mask;
            return 1;
        }
        return 0;
    }
    /* local defaults (corplink-rs masks; SPEC_VPN §2.4) */
    if (!strcmp(path, "/api/vpn/list")) { *mask = FL_SIGN_MASK_VPN_LIST; return 1; }
    if (!strcmp(path, "/vpn/conn")) { *mask = FL_SIGN_MASK_VPN_CONN; return 1; }
    return 0;
}

/* ------------------------------------------------------------ generic call */

static void absorb_response(fl_client *c, const char *host, const char *path, const fl_http_response *hr) {
    time_t now = (time_t)(c->clock ? c->clock(c->clock_user) : (long long)time(NULL));
    for (int i = 0; i < hr->set_cookie_count; i++)
        fl_jar_set_from_header(&c->cfg->jar, host, path, hr->set_cookies[i], now);
    if (hr->date) {
        time_t srv = fl_parse_http_date(hr->date);
        if (srv > 0) c->cfg->server_time_offset = (long long)srv - (long long)now;
    }
    if (hr->set_cookie_count && c->autosave && c->cfg->path) {
        char err[128];
        fl_config_save(c->cfg, err, sizeof err);
    }
}

static void parse_envelope(fl_resp *out, const fl_http_response *hr) {
    out->http_status = hr->status;
    cJSON *root = (hr->body && hr->body_len) ? cJSON_ParseWithLength(hr->body, hr->body_len) : NULL;
    if (!root) {
        if (hr->status >= 200 && hr->status < 300) {
            /* 2xx with an empty body is a success with no data (e.g. some POSTs) */
            if (!hr->body_len) { out->code = FL_OK; fl_set_str(&out->message, ""); return; }
            char st[16];
            snprintf(st, sizeof st, "%ld", hr->status);
            resp_fail(out, FL_ERR_PARSE, "HTTP %s: response is not JSON", st);
        } else {
            char st[16];
            snprintf(st, sizeof st, "%ld", hr->status);
            resp_fail(out, FL_ERR_HTTP, "HTTP %s", st);
        }
        return;
    }
    out->root = root;
    const cJSON *code = cJSON_GetObjectItemCaseSensitive(root, "code");
    if (!cJSON_IsObject(root) || !code) {
        /* no envelope: treat the whole body as data (SPEC_CLIENT_API §3) */
        out->code = (hr->status >= 200 && hr->status < 300) ? FL_OK : FL_ERR_HTTP;
        out->data = root;
        fl_set_str(&out->message, "");
        return;
    }
    out->code = cJSON_IsNumber(code) ? code->valueint : fl_json_int(root, "code", FL_ERR_PARSE);
    fl_set_str(&out->message, fl_json_str(root, "message") ? fl_json_str(root, "message") : "");
    if (fl_json_str(root, "action")) fl_set_str(&out->action, fl_json_str(root, "action"));
    out->data = cJSON_GetObjectItemCaseSensitive(root, "data");
    /* Double envelope (user's reference client, seen on /api/v1/login): the
     * outer `data` is a JSON *string* holding the real object, e.g.
     * {"code":0,"data":"{\"next\":{\"action\":\"main\"}}"}. Parse it in place. */
    if (cJSON_IsString(out->data) && out->data->valuestring) {
        const char *t = out->data->valuestring;
        while (*t == ' ' || *t == '\t' || *t == '\r' || *t == '\n') t++;
        if (*t == '{' || *t == '[') {
            cJSON *inner = cJSON_Parse(t);
            if (inner) {
                cJSON_ReplaceItemInObjectCaseSensitive(root, "data", inner);
                out->data = inner;
            }
        }
    }
}

static int tenant_ready(const fl_client *c) {
    return c->cfg && c->cfg->company.domain && !strncmp(c->cfg->company.domain, "https://", 8);
}

/* pre-seed the device identity cookies for the tenant host (corplink-rs does;
 * SPEC_CLIENT_API §4.7 [I]). Values are the random stored ids, never machine data. */
static void seed_device_cookies(fl_client *c, const char *host) {
    if (!host || !*host) return;
    fl_config_ensure_device(c->cfg);
    if (!fl_jar_get(&c->cfg->jar, host, "device_id"))
        fl_jar_put(&c->cfg->jar, "device_id", c->cfg->device_id, host, "/", 1, 0);
    if (!fl_jar_get(&c->cfg->jar, host, "device_name"))
        fl_jar_put(&c->cfg->jar, "device_name", c->cfg->device_name, host, "/", 1, 0);
}

int fl_api_call(fl_client *c, const char *method, fl_host_kind kind, const char *path,
                const fl_kv *extra, int extra_n, const cJSON *body, fl_resp *out) {
    return fl_api_call_q(c, method, kind, path, FL_Q_BASE, extra, extra_n, body, out);
}

int fl_api_call_q(fl_client *c, const char *method, fl_host_kind kind, const char *path, fl_query_style qs,
                  const fl_kv *extra, int extra_n, const cJSON *body, fl_resp *out) {
    memset(out, 0, sizeof *out);
    c->warn[0] = 0;
    if (!c->tr.perform) { resp_fail(out, FL_ERR_STATE, "no transport%s", NULL); return out->code; }
    if (kind == FL_HOST_TENANT && !tenant_ready(c)) {
        resp_fail(out, FL_ERR_STATE, "no tenant configured (enter the company code first)%s", NULL);
        return out->code;
    }
    /* full URL */
    fl_buf url = {0};
    if (kind == FL_HOST_TENANT) {
        const char *d = c->cfg->company.domain;
        size_t dl = strlen(d);
        while (dl && d[dl - 1] == '/') dl--;
        fl_buf_append(&url, d, dl);
    }
    fl_buf_puts(&url, path);
    char *query = build_query(c, qs, extra, extra_n);
    if (query && *query) fl_buf_printf(&url, "%s%s", strchr(url.data, '?') ? "&" : "?", query);
    free(query);

    char *host = NULL, *upath = NULL, *uquery = NULL;
    fl_url_split(url.data, &host, &upath, &uquery);
    if (kind == FL_HOST_TENANT) seed_device_cookies(c, host);

    char *body_txt = body ? cJSON_PrintUnformatted(body) : NULL;
    if (!method) method = body ? "POST" : "GET";

    time_t now = (time_t)(c->clock ? c->clock(c->clock_user) : (long long)time(NULL));
    char *thost = NULL;
    if (kind == FL_HOST_NODE && tenant_ready(c)) {
        char *tp = NULL, *tq = NULL;
        fl_url_split(c->cfg->company.domain, &thost, &tp, &tq);
        free(tp);
        free(tq);
    }
    char *cookie = fl_jar_header(&c->cfg->jar, host, upath, thost, now);
    const char *csrf = fl_jar_get(&c->cfg->jar, host, "csrf-token");
    const char *admin_csrf = fl_jar_get(&c->cfg->jar, host, "admin-csrf-token");
    if (!admin_csrf && thost) admin_csrf = fl_jar_get(&c->cfg->jar, thost, "admin-csrf-token");
    const char *jwt = NULL;
    if (kind == FL_HOST_NODE) {
        /* SPEC_VPN §2.1: node requests carry jwt-token = value of cookie vpn-token */
        if (!csrf && thost) csrf = fl_jar_get(&c->cfg->jar, thost, "csrf-token");
        jwt = fl_jar_get(&c->cfg->jar, host, "vpn-token");
        if (!jwt && thost) jwt = fl_jar_get(&c->cfg->jar, thost, "vpn-token");
    }
    char *ua = fl_client_user_agent(c->cfg);

    /* signing */
    char *sign = NULL;
    uint64_t mask = 0;
    if (fl_sign_rule_lookup(c->cfg, upath, &mask)) {
        if (c->sign_secret_len) {
            fl_sign_input si = {0};
            si.method = method;
            si.path = upath;
            si.query = uquery;
            si.body = (const uint8_t *)body_txt;
            si.body_len = body_txt ? strlen(body_txt) : 0;
            si.cookie = cookie;
            si.csrf_token = csrf;
            si.jwt_token = jwt;
            sign = fl_sign_request(c->sign_secret, c->sign_secret_len, c->cfg->company.code,
                                   c->cfg->device_id, mask, &si);
        } else {
            snprintf(c->warn, sizeof c->warn,
                     "%s needs a Sign header but no signing secret is set (config sign_secret / env %s)",
                     upath, FL_SIGN_SECRET_ENV);
        }
    }

    /* Origin / Referer = tenant origin on tenant and node requests, and the
     * admin-csrf-token echo: both from the user's reference client (the
     * portal JS's getCsrfTokenHeaders; the node checks the CSRF pair). */
    char *origin = NULL, *referer = NULL;
    if ((kind == FL_HOST_TENANT || kind == FL_HOST_NODE) && tenant_ready(c)) {
        const char *d = c->cfg->company.domain;
        size_t dl = strlen(d);
        while (dl && d[dl - 1] == '/') dl--;
        fl_buf o = {0}, rf = {0};
        fl_buf_append(&o, d, dl);
        fl_buf_append(&rf, d, dl);
        fl_buf_puts(&rf, "/");
        origin = fl_buf_steal(&o);
        referer = fl_buf_steal(&rf);
    }

    fl_header hdrs[14];
    int nh = 0;
    hdrs[nh++] = (fl_header){ "User-Agent", ua };
    hdrs[nh++] = (fl_header){ "Accept", "application/json" };
    hdrs[nh++] = (fl_header){ "Accept-Language", "en-US" };
    if (body_txt) hdrs[nh++] = (fl_header){ "Content-Type", "application/json" };
    if (cookie && *cookie) hdrs[nh++] = (fl_header){ "Cookie", cookie };
    if (csrf && *csrf) hdrs[nh++] = (fl_header){ "csrf-token", csrf };
    if (admin_csrf && *admin_csrf) hdrs[nh++] = (fl_header){ "admin-csrf-token", admin_csrf };
    if (origin) {
        hdrs[nh++] = (fl_header){ "Origin", origin };
        hdrs[nh++] = (fl_header){ "Referer", referer };
    }
    if (jwt && *jwt) hdrs[nh++] = (fl_header){ "jwt-token", jwt };
    if (sign) hdrs[nh++] = (fl_header){ "Sign", sign };

    fl_http_request req = {0};
    req.method = method;
    req.url = url.data;
    req.headers = hdrs;
    req.header_count = nh;
    req.body = body_txt;
    req.body_len = body_txt ? strlen(body_txt) : 0;
    req.tls = FL_TLS_SYSTEM;
    req.timeout_ms = 20000;
    char *pin = NULL;
    if (kind == FL_HOST_TENANT) {
        const fl_company *co = &c->cfg->company;
        if (co->enable_self_signed && co->self_signed_cert && *co->self_signed_cert) {
            req.tls = FL_TLS_CUSTOM_CA;
            req.ca_pem = co->self_signed_cert;
        }
        if (co->enable_public_key && co->public_key && *co->public_key) {
            pin = fl_pin_from_public_key(co->public_key);
            if (pin) req.pinned_key = pin;
            else snprintf(c->warn, sizeof c->warn, "tenant public_key not understood; key pinning skipped");
        }
    }

    if (kind == FL_HOST_NODE) {
        /* nodes are addressed by IP: peer verified (tenant CA when self-signed), host name not */
        const fl_company *co = &c->cfg->company;
        req.tls = FL_TLS_NODE;
        if (co->enable_self_signed && co->self_signed_cert && *co->self_signed_cert) req.ca_pem = co->self_signed_cert;
        req.insecure = c->cfg->insecure_nodes;
        req.timeout_ms = 15000;
    }

    /* upstream proxy (chaining) */
    fl_upstream up;
    char proxy_url[300] = "", uperr[160] = "";
    if (fl_upstream_parse(c->cfg->upstream_proxy, &up, uperr, sizeof uperr) == 0 && up.scheme != FL_UP_NONE) {
        fl_upstream_curl_url(&up, proxy_url, sizeof proxy_url);
        req.proxy = proxy_url;
        req.proxy_user = up.user[0] ? up.user : NULL;
        req.proxy_pass = up.user[0] ? up.pass : NULL;
    }

    fl_http_response hr;
    memset(&hr, 0, sizeof hr);
    if (uperr[0]) {
        out->http_status = 0;
        resp_fail(out, FL_ERR_TRANSPORT, "%s", uperr);
    } else if (c->tr.perform(c->tr.user, &req, &hr) != 0 || hr.status == 0) {
        out->http_status = 0;
        resp_fail(out, FL_ERR_TRANSPORT, "network error: %s", hr.error[0] ? hr.error : "unknown");
    } else {
        absorb_response(c, host, upath, &hr);
        parse_envelope(out, &hr);
    }
    if (out->code == FL_CODE_SESSION_INVALID) c->cfg->logged_in = 0;

    fl_http_response_free(&hr);
    fl_upstream_wipe(&up);
    free(origin);
    free(referer);
    free(pin);
    free(sign);
    free(ua);
    free(cookie);
    if (body_txt) { fl_secure_zero(body_txt, strlen(body_txt)); free(body_txt); }
    free(host);
    free(thost);
    free(upath);
    free(uquery);
    fl_buf_free(&url);
    return out->code;
}

/* ------------------------------------------------------------ discovery */

static void company_from_json(fl_company *k, const cJSON *d) {
    const char *s;
#define STR(field) if ((s = fl_json_str(d, #field))) fl_set_str(&k->field, s)
    STR(name); STR(en_name); STR(zh_name); STR(domain); STR(self_signed_cert); STR(public_key);
    STR(tenant_type); STR(backup_domain);
#undef STR
    k->enable_self_signed = fl_json_bool(d, "enable_self_signed", 0);
    k->enable_public_key = fl_json_bool(d, "enable_public_key", 0);
    k->enable_backup_domain = fl_json_bool(d, "enable_backup_domain", 0);
    k->enable_spa = fl_json_bool(d, "enable_spa", 0);
    k->spa_port = fl_json_int(d, "spa_port", 0);
    /* force https (SPEC_CLIENT_API §2.1: http -> https) */
    if (k->domain && !strncmp(k->domain, "http://", 7)) {
        fl_buf b = {0};
        fl_buf_printf(&b, "https://%s", k->domain + 7);
        free(k->domain);
        k->domain = fl_buf_steal(&b);
    } else if (k->domain && !strstr(k->domain, "://")) {
        fl_buf b = {0};
        fl_buf_printf(&b, "https://%s", k->domain);
        free(k->domain);
        k->domain = fl_buf_steal(&b);
    }
}

static int match_one(fl_client *c, const char *url, const char *code, fl_resp *out) {
    cJSON *body = cJSON_CreateObject();
    cJSON_AddStringToObject(body, "code", code);
    /* reference client: POST /api/match?language=en {code}, nothing else */
    fl_api_call_q(c, "POST", FL_HOST_ABSOLUTE, url, FL_Q_LANG, NULL, 0, body, out);
    cJSON_Delete(body);
    return out->code;
}

int fl_api_match(fl_client *c, const char *input, fl_resp *out) {
    memset(out, 0, sizeof *out);
    if (!input) { resp_fail(out, FL_ERR_STATE, "empty company code%s", NULL); return out->code; }
    char *in = fl_strdup(input);
    fl_trim_inplace(in);
    char *unit = strchr(in, '/');
    if (unit) *unit++ = 0;
    fl_trim_inplace(in);
    if (!*in) {
        free(in);
        resp_fail(out, FL_ERR_STATE, "empty company code%s", NULL);
        return out->code;
    }
    const char *urls[3];
    int nu = 0;
    if (c->cfg->match_url && *c->cfg->match_url) urls[nu++] = c->cfg->match_url;
    urls[nu++] = FL_MATCH_URL_PRIMARY;
    urls[nu++] = FL_MATCH_URL_FALLBACK;
    for (int i = 0; i < nu; i++) {
        if (i) fl_resp_free(out);
        match_one(c, urls[i], in, out);
        /* fall back only when the host itself failed, not when it answered */
        int host_failed = out->code == FL_ERR_TRANSPORT || out->code == FL_ERR_HTTP || out->code == FL_ERR_PARSE;
        if (!host_failed) break;
    }
    if (out->code == FL_OK) {
        if (!cJSON_IsObject(out->data) || !fl_json_str(out->data, "domain") || !*fl_json_str(out->data, "domain")) {
            resp_fail(out, FL_ERR_PARSE, "company not found (no domain in /api/match reply)%s", NULL);
        } else {
            fl_company *k = &c->cfg->company;
            int changed_tenant = !k->code || fl_strcasecmp(k->code, in) != 0;
            if (changed_tenant) {
                fl_company_free(k);
                fl_config_clear_session(c->cfg);
                fl_config_set_rules(c->cfg, NULL, 0);
                c->cfg->server_signing_enabled = -1;
            }
            fl_set_str(&k->code, in);
            fl_set_str(&k->unit_union_id, unit && *unit ? unit : NULL);
            company_from_json(k, out->data);
            if (c->autosave && c->cfg->path) {
                char err[128];
                fl_config_save(c->cfg, err, sizeof err);
            }
        }
    }
    free(in);
    return out->code;
}

int fl_api_ping(fl_client *c, fl_resp *out) {
    return fl_api_call(c, "GET", FL_HOST_TENANT, "/api/info/ping", NULL, 0, NULL, out);
}

/* ------------------------------------------------------------ login */

/* 3.2.16 login calls carry no query parameters (reference client; F1 sent
 * the daemon base set, see fl_query_style). */
int fl_api_login_setting(fl_client *c, fl_resp *out) {
    return fl_api_call_q(c, "GET", FL_HOST_TENANT, "/api/login/setting", FL_Q_NONE, NULL, 0, NULL, out);
}

static int post_json_q(fl_client *c, const char *path, fl_query_style qs, cJSON *body, fl_resp *out) {
    int rc = fl_api_call_q(c, "POST", FL_HOST_TENANT, path, qs, NULL, 0, body, out);
    cJSON_Delete(body);
    return rc;
}

static int post_json(fl_client *c, const char *path, cJSON *body, fl_resp *out) {
    return post_json_q(c, path, FL_Q_NONE, body, out);
}

static cJSON *scene_body(void) {
    cJSON *b = cJSON_CreateObject();
    cJSON_AddStringToObject(b, "login_scene", FL_LOGIN_SCENE);
    return b;
}

/* the official UI encrypts password.trim() */
static char *enc_trimmed(const char *pw) {
    char *t = fl_strdup(pw ? pw : "");
    if (!t) return NULL;
    fl_trim_inplace(t);
    char *e = fl_password_encrypt(t);
    fl_secure_zero(t, strlen(t));
    free(t);
    return e;
}

static char *trimmed(const char *s) {
    char *t = fl_strdup(s ? s : "");
    fl_trim_inplace(t);
    return t;
}

int fl_api_login_password(fl_client *c, const char *account_type, const char *account,
                          const char *password, fl_resp *out) {
    char *enc = enc_trimmed(password);
    char *acc = trimmed(account);
    if (!enc || !acc) {
        free(enc); free(acc);
        memset(out, 0, sizeof *out);
        resp_fail(out, FL_ERR_STATE, "password encryption failed%s", NULL);
        return out->code;
    }
    cJSON *b = scene_body();
    cJSON_AddStringToObject(b, "account_type", (account_type && *account_type) ? account_type : "email");
    cJSON_AddStringToObject(b, "account", acc);
    cJSON_AddStringToObject(b, "password", enc);
    fl_secure_zero(enc, strlen(enc));
    free(enc);
    free(acc);
    return post_json(c, "/api/v1/login", b, out);
}

int fl_api_login_send(fl_client *c, const char *channel, const char *account, fl_resp *out) {
    char *acc = trimmed(account);
    cJSON *b = scene_body();
    cJSON_AddStringToObject(b, "account", acc ? acc : "");
    cJSON_AddStringToObject(b, "account_type", channel);
    cJSON_AddStringToObject(b, "login_type", channel);
    free(acc);
    return post_json(c, "/api/v1/login/send", b, out);
}

int fl_api_login_verify(fl_client *c, const char *account_type, const char *login_type,
                        const char *account, const char *code, fl_resp *out) {
    char *acc = trimmed(account), *cd = trimmed(code);
    cJSON *b = scene_body();
    cJSON_AddStringToObject(b, "account_type", account_type);
    cJSON_AddStringToObject(b, "login_type", login_type);
    cJSON_AddStringToObject(b, "account", acc ? acc : "");
    cJSON_AddStringToObject(b, "code", cd ? cd : "");
    free(acc);
    free(cd);
    return post_json(c, "/api/v1/login/verify", b, out);
}

int fl_api_mfa_send(fl_client *c, const char *mfa_type, const char *account, fl_resp *out) {
    cJSON *b = cJSON_CreateObject();
    cJSON_AddStringToObject(b, "mfa_type", mfa_type);
    cJSON_AddStringToObject(b, "login_scene", FL_LOGIN_SCENE);
    cJSON_AddStringToObject(b, "account", account ? account : "");
    return post_json_q(c, "/api/v1/login/mfa/send", FL_Q_OS, b, out);
}

int fl_api_mfa_verify(fl_client *c, const char *mfa_type, const char *account, const char *code,
                      fl_resp *out) {
    cJSON *b = cJSON_CreateObject();
    cJSON_AddStringToObject(b, "mfa_type", mfa_type);
    cJSON_AddStringToObject(b, "login_scene", FL_LOGIN_SCENE);
    cJSON_AddStringToObject(b, "account", account ? account : "");
    if (mfa_type && !strcmp(mfa_type, "password")) {
        char *enc = enc_trimmed(code);
        cJSON_AddStringToObject(b, "password", enc ? enc : "");
        cJSON_AddStringToObject(b, "code", "");
        if (enc) { fl_secure_zero(enc, strlen(enc)); free(enc); }
    } else {
        char *cd = trimmed(code);
        cJSON_AddStringToObject(b, "code", cd ? cd : "");
        free(cd);
    }
    return post_json_q(c, "/api/v1/login/mfa/verify", FL_Q_OS, b, out);
}

int fl_api_mfa_types(fl_client *c, fl_resp *out) {
    return fl_api_call_q(c, "GET", FL_HOST_TENANT, "/api/mfa/type", FL_Q_OS, NULL, 0, NULL, out);
}

int fl_api_vpn_mfa_verify(fl_client *c, const char *code, const char *code_type, fl_resp *out) {
    char *cd = trimmed(code);
    cJSON *b = cJSON_CreateObject();
    cJSON_AddStringToObject(b, "mfa_scene", "vpn");
    cJSON_AddStringToObject(b, "code", cd ? cd : "");
    cJSON_AddStringToObject(b, "code_type", (code_type && *code_type) ? code_type : "otp");
    free(cd);
    return post_json(c, "/api/mfa/code/verify", b, out);
}

int fl_api_vpn_mfa_send(fl_client *c, const char *code_type, fl_resp *out) {
    cJSON *b = cJSON_CreateObject();
    cJSON_AddStringToObject(b, "mfa_scene", "vpn");
    cJSON_AddStringToObject(b, "code_type", code_type ? code_type : "");
    return post_json(c, "/api/mfa/code/send", b, out);
}

int fl_api_login_select(fl_client *c, const char *select_uid, fl_resp *out) {
    cJSON *b = cJSON_CreateObject();
    cJSON_AddStringToObject(b, "select_uid", select_uid ? select_uid : "");
    cJSON_AddStringToObject(b, "login_scene", FL_LOGIN_SCENE);
    return post_json(c, "/api/v1/login/select", b, out);
}

int fl_api_login_skip(fl_client *c, fl_resp *out) {
    cJSON *b = cJSON_CreateObject();
    cJSON_AddStringToObject(b, "action", "ChangeInitPassword");
    return post_json(c, "/api/v1/login/skip", b, out);
}

int fl_api_password_reset(fl_client *c, const cJSON *fields, const char *new_password, fl_resp *out) {
    cJSON *b = fields ? cJSON_Duplicate(fields, 1) : cJSON_CreateObject();
    char *enc = enc_trimmed(new_password);
    cJSON_DeleteItemFromObjectCaseSensitive(b, "password");
    cJSON_AddStringToObject(b, "password", enc ? enc : "");
    if (!cJSON_GetObjectItemCaseSensitive(b, "login_scene")) cJSON_AddStringToObject(b, "login_scene", FL_LOGIN_SCENE);
    if (enc) { fl_secure_zero(enc, strlen(enc)); free(enc); }
    return post_json(c, "/api/v1/login/password/reset", b, out);
}

int fl_api_radius_challenge(fl_client *c, const cJSON *fields, const char *username, fl_resp *out) {
    cJSON *b = fields ? cJSON_Duplicate(fields, 1) : cJSON_CreateObject();
    cJSON_DeleteItemFromObjectCaseSensitive(b, "username");
    cJSON_DeleteItemFromObjectCaseSensitive(b, "login_scene");
    cJSON_AddStringToObject(b, "username", username ? username : "");
    cJSON_AddStringToObject(b, "login_scene", FL_LOGIN_SCENE);
    return post_json(c, "/api/v1/login/radius/challenge", b, out);
}

int fl_api_qr_token(fl_client *c, fl_resp *out) {
    return fl_api_call_q(c, "GET", FL_HOST_TENANT, "/api/login/token", FL_Q_NONE, NULL, 0, NULL, out);
}

int fl_api_qr_check(fl_client *c, const char *token, fl_resp *out) {
    fl_kv q[] = { { "token", token ? token : "" }, { "login_scene", FL_LOGIN_SCENE } };
    return fl_api_call_q(c, "GET", FL_HOST_TENANT, "/api/login/token/check", FL_Q_NONE, q, 2, NULL, out);
}

int fl_api_sso_link(fl_client *c, const char *alias_key, const char *code_challenge, fl_resp *out) {
    fl_kv q[3];
    int n = 0;
    q[n++] = (fl_kv){ "code_challenge", code_challenge ? code_challenge : "" };
    q[n++] = (fl_kv){ "code_challenge_method", "S256" };
    if (alias_key && *alias_key) q[n++] = (fl_kv){ "alias_key", alias_key };
    return fl_api_call_q(c, "GET", FL_HOST_TENANT, "/api/tpslogin/link", FL_Q_NONE, q, n, NULL, out);
}

int fl_api_sso_token_check(fl_client *c, const char *token, fl_resp *out) {
    cJSON *b = scene_body();
    cJSON_AddStringToObject(b, "token", token ? token : "");
    return post_json(c, "/api/tpslogin/token/check", b, out);
}

int fl_api_sso_callback(fl_client *c, const char *code, const char *state,
                        const char *alias_key, const char *code_verifier, fl_resp *out) {
    cJSON *b = scene_body();
    cJSON_AddStringToObject(b, "code", code ? code : "");
    cJSON_AddStringToObject(b, "state", state ? state : "");
    cJSON_AddStringToObject(b, "alias_key", alias_key ? alias_key : "");
    cJSON_AddStringToObject(b, "code_verifier", code_verifier ? code_verifier : "");
    return post_json(c, "/api/tpslogin/device/callback", b, out);
}

int fl_api_agreement_config(fl_client *c, fl_resp *out) {
    return fl_api_call(c, "GET", FL_HOST_TENANT, "/api/v1/config/agreement", NULL, 0, NULL, out);
}

int fl_api_agreement_signlist(fl_client *c, fl_resp *out) {
    return fl_api_call(c, "GET", FL_HOST_TENANT, "/api/v2/agreement/signlist", NULL, 0, NULL, out);
}

int fl_api_agreement_sign(fl_client *c, const cJSON *body, fl_resp *out) {
    /* base query parameters, like the other config endpoints; the body is
     * caller-built because the agreement schema is [U] */
    return fl_api_call(c, "POST", FL_HOST_TENANT, "/api/v2/agreement/sign", NULL, 0, body, out);
}

int fl_api_client_config(fl_client *c, fl_resp *out) {
    int rc = fl_api_call(c, "GET", FL_HOST_TENANT, "/api/v1/config/client", NULL, 0, NULL, out);
    if (rc != FL_OK || !cJSON_IsObject(out->data)) return rc;
    const cJSON *sc = cJSON_GetObjectItemCaseSensitive(out->data, "signing_config");
    if (!cJSON_IsObject(sc)) return rc;
    c->cfg->server_signing_enabled = fl_json_bool(sc, "enable", 1);
    const cJSON *rules = cJSON_GetObjectItemCaseSensitive(sc, "rules");
    fl_sign_rule tmp[64];
    int n = 0;
    const cJSON *r;
    cJSON_ArrayForEach(r, rules) {
        const cJSON *urls = cJSON_GetObjectItemCaseSensitive(r, "urls");
        const cJSON *m = cJSON_GetObjectItemCaseSensitive(r, "signing_input_params");
        uint64_t mask = cJSON_IsNumber(m) ? (uint64_t)m->valuedouble
                        : (cJSON_IsString(m) ? strtoull(m->valuestring, NULL, 10) : 0);
        int en = fl_json_bool(r, "enable_signing", 1);
        const cJSON *u;
        cJSON_ArrayForEach(u, urls) {
            if (!cJSON_IsString(u) || n >= (int)FL_ARRAY_LEN(tmp)) continue;
            tmp[n].url = u->valuestring;
            tmp[n].mask = mask;
            tmp[n].enable = en;
            n++;
        }
    }
    if (n) fl_config_set_rules(c->cfg, tmp, n);
    if (c->autosave && c->cfg->path) {
        char err[128];
        fl_config_save(c->cfg, err, sizeof err);
    }
    return rc;
}

int fl_api_logout(fl_client *c, fl_resp *out) {
    fl_kv q[] = { { "logout_all", "false" }, { "code", c->cfg->company.code ? c->cfg->company.code : "" } };
    int rc = fl_api_call(c, "GET", FL_HOST_TENANT, "/api/logout", q, 2, NULL, out);
    /* the endpoint answers with a redirect on some tenants (corplink-rs: 302) */
    if (rc == FL_ERR_HTTP && out->http_status >= 300 && out->http_status < 400) {
        out->code = rc = FL_OK;
    }
    fl_config_clear_session(c->cfg);
    if (c->autosave && c->cfg->path) {
        char err[128];
        fl_config_save(c->cfg, err, sizeof err);
    }
    return rc;
}

/* ------------------------------------------------------------ VPN list */

void fl_vpn_list_free(fl_vpn_list *l) {
    for (int i = 0; i < l->count; i++) {
        fl_vpn_node *n = &l->nodes[i];
        free(n->name); free(n->display_name); free(n->icon); free(n->ip); free(n->tag_name);
    }
    free(l->nodes);
    memset(l, 0, sizeof *l);
}

int fl_api_vpn_list(fl_client *c, fl_vpn_list *list, fl_resp *out) {
    memset(list, 0, sizeof *list);
    int rc = fl_api_call(c, "GET", FL_HOST_TENANT, "/api/vpn/list", NULL, 0, NULL, out);
    if (rc != FL_OK) return rc;
    const cJSON *arr = out->data;
    if (cJSON_IsObject(arr)) {   /* tolerate {list:[...]} wrappers */
        const cJSON *l = cJSON_GetObjectItemCaseSensitive(arr, "list");
        if (cJSON_IsArray(l)) arr = l;
    }
    if (!cJSON_IsArray(arr)) return rc;
    int n = cJSON_GetArraySize(arr);
    list->nodes = calloc((size_t)(n ? n : 1), sizeof *list->nodes);
    if (!list->nodes) return rc;
    const cJSON *it;
    cJSON_ArrayForEach(it, arr) {
        if (!cJSON_IsObject(it)) continue;
        fl_vpn_node *v = &list->nodes[list->count++];
        v->id = fl_json_int(it, "id", 0);
        v->name = fl_strdup(fl_json_str(it, "name"));
        const char *dn = fl_json_str(it, "display_name");
        if (!dn) dn = fl_json_str(it, "en_name");
        v->display_name = fl_strdup(dn ? dn : fl_json_str(it, "name"));
        v->icon = fl_strdup(fl_json_str(it, "icon"));
        v->ip = fl_strdup(fl_json_str(it, "ip"));
        v->tag_name = fl_strdup(fl_json_str(it, "tag_name"));
        v->vpn_port = fl_json_int(it, "vpn_port", 0);
        v->api_port = fl_json_int(it, "api_port", 0);
        v->protocol_mode = fl_json_int(it, "protocol_mode", 0);
        v->mode = fl_json_int(it, "mode", 0);
        v->timeout = fl_json_int(it, "timeout", 0);
        v->exclude = fl_json_bool(it, "exclude", 0);
        v->dedicated = fl_json_bool(it, "dedicated", 0);
    }
    return rc;
}
