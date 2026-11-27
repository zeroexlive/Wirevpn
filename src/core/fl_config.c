#include "fl_config.h"
#include "fl_spoof.h"
#include "fl_util.h"
#include "cJSON.h"

#include <errno.h>
#include <stddef.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* RFC 3986 percent-encoding of everything but unreserved characters (userinfo) */
static char *pct_escape(const char *in) {
    fl_buf b = {0};
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        if ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '-' ||
            *p == '.' || *p == '_' || *p == '~')
            fl_buf_append(&b, (const char *)p, 1);
        else fl_buf_printf(&b, "%%%02X", *p);
    }
    if (!b.data) fl_buf_puts(&b, "");
    return fl_buf_steal(&b);
}

/* ------------------------------------------------------------ spoof profiles */

static const fl_spoof_profile PROFILES[FL_OS_COUNT] = {
    [FL_OS_WINDOWS] = {
        .id = "windows", .label = "Windows",
        .os = "Windows", .os_version = "10.0.19045", .os_release = "Windows 10 Pro", .os_version_patch = "",
        .brand = "LENOVO", .model = "ThinkPad T14 Gen 2", .soc = "x86_64", .language = "en",
        .build_number = "8362",
        .ua_app_version = FL_SPOOF_APP_VERSION, .ua_platform = "windows", .ua_os_name = "Windows",
        .device_name_prefix = "DESKTOP-", .device_name_rand = 7, .android_query = 0 },
    [FL_OS_MACOS] = {
        .id = "macos", .label = "macOS",
        .os = "Mac", .os_version = "14.6.1", .os_release = "macOS 14.6.1", .os_version_patch = "",
        .brand = "Apple", .model = "MacBookPro18,3", .soc = "arm64", .language = "en",
        .build_number = "8362",
        .ua_app_version = FL_SPOOF_APP_VERSION, .ua_platform = "macos", .ua_os_name = "macOS",
        .device_name_prefix = "MacBook-Pro-", .device_name_rand = 4, .android_query = 0 },
    [FL_OS_ANDROID] = {
        .id = "android", .label = "Android",
        .os = "Android", .os_version = "10", .os_release = "Android 10", .os_version_patch = "",
        .brand = "Google", .model = "Pixel 4", .soc = "arm64-v8a", .language = "en",
        .build_number = "2008",
        .ua_app_version = "201000", .ua_platform = "GooglePixel", .ua_os_name = "Android",
        .device_name_prefix = "Pixel 4", .device_name_rand = 0, .android_query = 1 },
};

const fl_spoof_profile *fl_spoof_profile_get(fl_os_kind k) {
    return (unsigned)k < FL_OS_COUNT ? &PROFILES[k] : &PROFILES[FL_OS_WINDOWS];
}

fl_os_kind fl_spoof_os_parse(const char *s, int *known) {
    if (known) *known = 1;
    if (!s || !*s) return FL_OS_WINDOWS;
    if (!fl_strcasecmp(s, "windows") || !fl_strcasecmp(s, "win")) return FL_OS_WINDOWS;
    if (!fl_strcasecmp(s, "macos") || !fl_strcasecmp(s, "mac") || !fl_strcasecmp(s, "darwin") ||
        !fl_strcasecmp(s, "osx"))
        return FL_OS_MACOS;
    if (!fl_strcasecmp(s, "android")) return FL_OS_ANDROID;
    if (known) *known = 0;
    return FL_OS_WINDOWS;
}

#define PROF_OFF(f) offsetof(fl_spoof_profile, f)
static const struct { const char *key; size_t off; long poff; const char *fixed; } SPOOF_KEYS[] = {
#define S(k, po, fx) { #k, offsetof(fl_spoof_cfg, k), po, fx }
    S(os, (long)PROF_OFF(os), NULL),
    S(app_version, -1, FL_SPOOF_APP_VERSION),
    S(build_number, (long)PROF_OFF(build_number), NULL),
    S(client_source, -1, FL_SPOOF_CLIENT_SOURCE),
    S(os_version, (long)PROF_OFF(os_version), NULL),
    S(os_release, (long)PROF_OFF(os_release), NULL),
    S(os_version_patch, (long)PROF_OFF(os_version_patch), NULL),
    S(brand, (long)PROF_OFF(brand), NULL),
    S(model, (long)PROF_OFF(model), NULL),
    S(soc, (long)PROF_OFF(soc), NULL),
    S(language, (long)PROF_OFF(language), NULL),
    S(ua_platform, (long)PROF_OFF(ua_platform), NULL),
    S(ua_os_name, (long)PROF_OFF(ua_os_name), NULL),
    S(ua_app_version, (long)PROF_OFF(ua_app_version), NULL),
#undef S
};

static char **spoof_slot(fl_spoof_cfg *s, size_t i) { return (char **)((char *)s + SPOOF_KEYS[i].off); }

int fl_config_os(const fl_config *c) { return (int)fl_spoof_os_parse(c ? c->spoof.os : NULL, NULL); }

const char *fl_spoof_get(const fl_config *c, const char *key) {
    const fl_spoof_profile *p = fl_spoof_profile_get((fl_os_kind)fl_config_os(c));
    for (size_t i = 0; i < FL_ARRAY_LEN(SPOOF_KEYS); i++) {
        if (strcmp(SPOOF_KEYS[i].key, key)) continue;
        /* `os` is the profile selector, never a free-form override */
        const char *v = (c && strcmp(key, "os")) ? *spoof_slot((fl_spoof_cfg *)&c->spoof, i) : NULL;
        if (v && *v) return v;
        if (SPOOF_KEYS[i].poff < 0) return SPOOF_KEYS[i].fixed;
        const char *pv = *(const char *const *)((const char *)p + SPOOF_KEYS[i].poff);
        return pv ? pv : "";
    }
    return "";
}

const char *fl_vpn_mode_name(int mode) { return mode == FL_MODE_PROXY ? "proxy" : "tun"; }

char *fl_config_default_path(void) {
    fl_buf b = {0};
    const char *x = getenv("XDG_CONFIG_HOME");
    if (x && *x == '/') fl_buf_printf(&b, "%s/corplink-c/config.json", x);
    else {
        const char *h = getenv("HOME");
        fl_buf_printf(&b, "%s/.config/corplink-c/config.json", (h && *h) ? h : ".");
    }
    return fl_buf_steal(&b);
}

void fl_config_init(fl_config *c) {
    memset(c, 0, sizeof *c);
    c->server_signing_enabled = -1;
    c->proxy_port = FL_PROXY_DEFAULT_PORT;
    c->proxy_direct = 1;
}

void fl_company_free(fl_company *co) {
    free(co->code); free(co->unit_union_id); free(co->name); free(co->en_name); free(co->zh_name);
    free(co->domain); free(co->self_signed_cert); free(co->public_key); free(co->tenant_type);
    free(co->backup_domain);
    memset(co, 0, sizeof *co);
}

void fl_config_set_rules(fl_config *c, const fl_sign_rule *rules, int n) {
    for (int i = 0; i < c->rule_count; i++) free(c->rules[i].url);
    free(c->rules);
    c->rules = NULL;
    c->rule_count = 0;
    if (n <= 0) return;
    c->rules = calloc((size_t)n, sizeof *c->rules);
    if (!c->rules) return;
    for (int i = 0; i < n; i++) {
        c->rules[i] = rules[i];
        c->rules[i].url = fl_strdup(rules[i].url);
    }
    c->rule_count = n;
}

void fl_config_free(fl_config *c) {
    free(c->path);
    fl_company_free(&c->company);
    free(c->device_id); free(c->device_name); free(c->last_account); free(c->last_account_type);
    free(c->match_url);
    free(c->device_name_os);
    if (c->upstream_proxy) fl_secure_zero(c->upstream_proxy, strlen(c->upstream_proxy));
    free(c->upstream_proxy);
    free(c->proxy_listen);
    if (c->sign_secret) fl_secure_zero(c->sign_secret, strlen(c->sign_secret));
    free(c->sign_secret);
    for (size_t i = 0; i < FL_ARRAY_LEN(SPOOF_KEYS); i++) free(*spoof_slot(&c->spoof, i));
    fl_config_set_rules(c, NULL, 0);
    fl_jar_free(&c->jar);
    memset(c, 0, sizeof *c);
}

void fl_config_clear_session(fl_config *c) {
    fl_jar_clear(&c->jar);
    c->logged_in = 0;
}

static int gen_device_name(fl_config *c) {
    const fl_spoof_profile *p = fl_spoof_profile_get((fl_os_kind)fl_config_os(c));
    static const char al[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    uint8_t r[16];
    char name[64];
    int n = p->device_name_rand;
    if (n < 0) n = 0;
    if (n > 15) n = 15;
    if (n && fl_random_bytes(r, (size_t)n)) return 0;
    size_t pl = strlen(p->device_name_prefix);
    if (pl > 40) pl = 40;
    memcpy(name, p->device_name_prefix, pl);
    for (int i = 0; i < n; i++) name[pl + (size_t)i] = al[r[i] % 36];
    name[pl + (size_t)n] = 0;
    fl_set_str(&c->device_name, name);
    fl_set_str(&c->device_name_os, p->id);
    return 1;
}

int fl_config_ensure_device(fl_config *c) {
    int changed = 0;
    if (!c->device_id || strlen(c->device_id) != 32) {
        uint8_t r[16];
        char hex[33];
        if (fl_random_bytes(r, sizeof r)) return 0;
        fl_hex_encode(r, sizeof r, hex);
        fl_set_str(&c->device_id, hex);
        changed = 1;
    }
    const fl_spoof_profile *p = fl_spoof_profile_get((fl_os_kind)fl_config_os(c));
    if (!c->device_name || !*c->device_name) {
        changed |= gen_device_name(c);
    } else if (!c->device_name_os) {
        /* configs from F1/F2 had Windows names only */
        fl_set_str(&c->device_name_os, "windows");
        changed = 1;
        if (strcmp(p->id, "windows")) changed |= gen_device_name(c);
    } else if (strcmp(c->device_name_os, p->id)) {
        /* the profile changed: a generated name of another platform would be inconsistent */
        changed |= gen_device_name(c);
    }
    return changed;
}

int fl_config_set_os(fl_config *c, int kind) {
    const fl_spoof_profile *p = fl_spoof_profile_get((fl_os_kind)kind);
    int before = fl_config_os(c);
    int had = c->spoof.os && !strcmp(c->spoof.os, p->id);
    fl_set_str(&c->spoof.os, p->id);
    int ch = fl_config_ensure_device(c);
    return (before != kind || !had || ch) ? 1 : 0;
}

/* ------------------------------------------------------------ JSON I/O */

static void jstr(const cJSON *o, const char *k, char **dst) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, k);
    if (cJSON_IsString(v)) fl_set_str(dst, v->valuestring);
}
static void jint(const cJSON *o, const char *k, int *dst) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, k);
    if (cJSON_IsNumber(v)) *dst = v->valueint;
    else if (cJSON_IsBool(v)) *dst = cJSON_IsTrue(v);
}
static void put_str(cJSON *o, const char *k, const char *v) { if (v) cJSON_AddStringToObject(o, k, v); }

int fl_config_load(fl_config *c, const char *path, char *err, size_t errcap) {
    fl_set_str(&c->path, path ? path : NULL);
    if (!c->path) c->path = fl_config_default_path();
    FILE *f = fopen(c->path, "rb");
    if (!f) {
        if (errno == ENOENT) return 0;
        snprintf(err, errcap, "cannot open %s: %s", c->path, strerror(errno));
        return -1;
    }
    fl_buf b = {0};
    char tmp[4096];
    size_t n;
    while ((n = fread(tmp, 1, sizeof tmp, f)) > 0) fl_buf_append(&b, tmp, n);
    fclose(f);
    cJSON *root = cJSON_Parse(b.data ? b.data : "");
    fl_buf_free(&b);
    if (!cJSON_IsObject(root)) {
        cJSON_Delete(root);
        snprintf(err, errcap, "%s is not valid JSON", c->path);
        return -1;
    }
    const cJSON *co = cJSON_GetObjectItemCaseSensitive(root, "company");
    if (cJSON_IsObject(co)) {
        fl_company *k = &c->company;
        jstr(co, "code", &k->code); jstr(co, "unit_union_id", &k->unit_union_id);
        jstr(co, "name", &k->name); jstr(co, "en_name", &k->en_name); jstr(co, "zh_name", &k->zh_name);
        jstr(co, "domain", &k->domain);
        jint(co, "enable_self_signed", &k->enable_self_signed); jstr(co, "self_signed_cert", &k->self_signed_cert);
        jint(co, "enable_public_key", &k->enable_public_key); jstr(co, "public_key", &k->public_key);
        jstr(co, "tenant_type", &k->tenant_type);
        jint(co, "enable_backup_domain", &k->enable_backup_domain); jstr(co, "backup_domain", &k->backup_domain);
        jint(co, "spa_port", &k->spa_port); jint(co, "enable_spa", &k->enable_spa);
    }
    jstr(root, "device_id", &c->device_id);
    jstr(root, "device_name", &c->device_name);
    jstr(root, "device_name_os", &c->device_name_os);
    /* upstream_proxy: URL string, or {scheme, host, port, username, password} */
    const cJSON *up = cJSON_GetObjectItemCaseSensitive(root, "upstream_proxy");
    if (cJSON_IsString(up) && *up->valuestring) fl_set_str(&c->upstream_proxy, up->valuestring);
    else if (cJSON_IsObject(up)) {
        const char *sc = cJSON_IsString(cJSON_GetObjectItemCaseSensitive(up, "scheme"))
                             ? cJSON_GetObjectItemCaseSensitive(up, "scheme")->valuestring : "socks5";
        const cJSON *h = cJSON_GetObjectItemCaseSensitive(up, "host");
        const cJSON *pt = cJSON_GetObjectItemCaseSensitive(up, "port");
        const cJSON *us = cJSON_GetObjectItemCaseSensitive(up, "username");
        const cJSON *pw = cJSON_GetObjectItemCaseSensitive(up, "password");
        if (cJSON_IsString(h) && *h->valuestring) {
            fl_buf ub = {0};
            fl_buf_printf(&ub, "%s://", sc);
            if (cJSON_IsString(us) && *us->valuestring) {
                char *eu = pct_escape(us->valuestring);
                char *ep = pct_escape(cJSON_IsString(pw) ? pw->valuestring : "");
                fl_buf_printf(&ub, "%s:%s@", eu, ep);
                free(eu);
                fl_secure_zero(ep, strlen(ep));
                free(ep);
            }
            int port = cJSON_IsNumber(pt) ? pt->valueint
                       : (cJSON_IsString(pt) ? atoi(pt->valuestring) : 0);
            if (strchr(h->valuestring, ':')) fl_buf_printf(&ub, "[%s]:%d", h->valuestring, port);
            else fl_buf_printf(&ub, "%s:%d", h->valuestring, port);
            fl_set_str(&c->upstream_proxy, ub.data);
            fl_secure_zero(ub.data, ub.len);
            fl_buf_free(&ub);
        }
    }
    const cJSON *vm = cJSON_GetObjectItemCaseSensitive(root, "vpn_mode");
    if (cJSON_IsString(vm)) c->vpn_mode = !fl_strcasecmp(vm->valuestring, "proxy") ? FL_MODE_PROXY : FL_MODE_TUN;
    jstr(root, "proxy_listen", &c->proxy_listen);
    jint(root, "proxy_port", &c->proxy_port);
    if (c->proxy_port <= 0 || c->proxy_port > 65535) c->proxy_port = FL_PROXY_DEFAULT_PORT;
    jint(root, "proxy_direct", &c->proxy_direct);
    jstr(root, "last_account", &c->last_account);
    jstr(root, "last_account_type", &c->last_account_type);
    jstr(root, "match_url", &c->match_url);
    jstr(root, "sign_secret", &c->sign_secret);
    jint(root, "insecure_nodes", &c->insecure_nodes);
    jint(root, "logged_in", &c->logged_in);
    jint(root, "server_signing_enabled", &c->server_signing_enabled);
    const cJSON *off = cJSON_GetObjectItemCaseSensitive(root, "server_time_offset");
    if (cJSON_IsNumber(off)) c->server_time_offset = (long long)off->valuedouble;
    const cJSON *sp = cJSON_GetObjectItemCaseSensitive(root, "spoof");
    if (cJSON_IsObject(sp))
        for (size_t i = 0; i < FL_ARRAY_LEN(SPOOF_KEYS); i++) jstr(sp, SPOOF_KEYS[i].key, spoof_slot(&c->spoof, i));
    const cJSON *rules = cJSON_GetObjectItemCaseSensitive(root, "sign_rules");
    if (cJSON_IsArray(rules)) {
        int nr = cJSON_GetArraySize(rules), k = 0;
        fl_sign_rule *tmpr = calloc((size_t)(nr ? nr : 1), sizeof *tmpr);
        const cJSON *r;
        cJSON_ArrayForEach(r, rules) {
            const cJSON *u = cJSON_GetObjectItemCaseSensitive(r, "url");
            const cJSON *m = cJSON_GetObjectItemCaseSensitive(r, "mask");
            if (!tmpr || !cJSON_IsString(u) || !cJSON_IsNumber(m)) continue;
            tmpr[k].url = u->valuestring;
            tmpr[k].mask = (uint64_t)m->valuedouble;
            tmpr[k].enable = cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(r, "enable")) ? 0 : 1;
            k++;
        }
        fl_config_set_rules(c, tmpr, k);
        free(tmpr);
    }
    const cJSON *ck = cJSON_GetObjectItemCaseSensitive(root, "cookies");
    const cJSON *e;
    cJSON_ArrayForEach(e, ck) {
        const cJSON *nm = cJSON_GetObjectItemCaseSensitive(e, "name");
        const cJSON *vl = cJSON_GetObjectItemCaseSensitive(e, "value");
        const cJSON *dm = cJSON_GetObjectItemCaseSensitive(e, "domain");
        const cJSON *pt = cJSON_GetObjectItemCaseSensitive(e, "path");
        const cJSON *ho = cJSON_GetObjectItemCaseSensitive(e, "host_only");
        const cJSON *ex = cJSON_GetObjectItemCaseSensitive(e, "expires");
        if (!cJSON_IsString(nm) || !cJSON_IsString(vl) || !cJSON_IsString(dm)) continue;
        fl_jar_put(&c->jar, nm->valuestring, vl->valuestring, dm->valuestring,
                   cJSON_IsString(pt) ? pt->valuestring : "/", cJSON_IsTrue(ho),
                   cJSON_IsNumber(ex) ? (time_t)ex->valuedouble : 0);
    }
    cJSON_Delete(root);
    return 0;
}

static int mkdir_p(const char *dir) {
    char *d = fl_strdup(dir);
    if (!d) return -1;
    for (char *p = d + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        if (mkdir(d, 0700) && errno != EEXIST) { free(d); return -1; }
        *p = '/';
    }
    int rc = (mkdir(d, 0700) && errno != EEXIST) ? -1 : 0;
    free(d);
    return rc;
}

int fl_config_save(const fl_config *c, char *err, size_t errcap) {
    if (!c->path) { snprintf(err, errcap, "no config path"); return -1; }
    cJSON *root = cJSON_CreateObject();
    cJSON *co = cJSON_AddObjectToObject(root, "company");
    const fl_company *k = &c->company;
    put_str(co, "code", k->code); put_str(co, "unit_union_id", k->unit_union_id);
    put_str(co, "name", k->name); put_str(co, "en_name", k->en_name); put_str(co, "zh_name", k->zh_name);
    put_str(co, "domain", k->domain);
    cJSON_AddBoolToObject(co, "enable_self_signed", k->enable_self_signed);
    put_str(co, "self_signed_cert", k->self_signed_cert);
    cJSON_AddBoolToObject(co, "enable_public_key", k->enable_public_key);
    put_str(co, "public_key", k->public_key);
    put_str(co, "tenant_type", k->tenant_type);
    cJSON_AddBoolToObject(co, "enable_backup_domain", k->enable_backup_domain);
    put_str(co, "backup_domain", k->backup_domain);
    cJSON_AddNumberToObject(co, "spa_port", k->spa_port);
    cJSON_AddBoolToObject(co, "enable_spa", k->enable_spa);
    put_str(root, "device_id", c->device_id);
    put_str(root, "device_name", c->device_name);
    put_str(root, "device_name_os", c->device_name_os);
    put_str(root, "upstream_proxy", c->upstream_proxy);
    cJSON_AddStringToObject(root, "vpn_mode", fl_vpn_mode_name(c->vpn_mode));
    put_str(root, "proxy_listen", c->proxy_listen);
    cJSON_AddNumberToObject(root, "proxy_port", c->proxy_port);
    cJSON_AddBoolToObject(root, "proxy_direct", c->proxy_direct);
    put_str(root, "last_account", c->last_account);
    put_str(root, "last_account_type", c->last_account_type);
    put_str(root, "match_url", c->match_url);
    put_str(root, "sign_secret", c->sign_secret);
    cJSON_AddBoolToObject(root, "insecure_nodes", c->insecure_nodes);
    cJSON_AddBoolToObject(root, "logged_in", c->logged_in);
    cJSON_AddNumberToObject(root, "server_signing_enabled", c->server_signing_enabled);
    cJSON_AddNumberToObject(root, "server_time_offset", (double)c->server_time_offset);
    cJSON *sp = cJSON_AddObjectToObject(root, "spoof");
    for (size_t i = 0; i < FL_ARRAY_LEN(SPOOF_KEYS); i++)
        put_str(sp, SPOOF_KEYS[i].key, *spoof_slot((fl_spoof_cfg *)&c->spoof, i));
    cJSON *rules = cJSON_AddArrayToObject(root, "sign_rules");
    for (int i = 0; i < c->rule_count; i++) {
        cJSON *r = cJSON_CreateObject();
        put_str(r, "url", c->rules[i].url);
        cJSON_AddNumberToObject(r, "mask", (double)c->rules[i].mask);
        cJSON_AddBoolToObject(r, "enable", c->rules[i].enable);
        cJSON_AddItemToArray(rules, r);
    }
    cJSON *ck = cJSON_AddArrayToObject(root, "cookies");
    for (int i = 0; i < c->jar.count; i++) {
        const fl_cookie *x = &c->jar.items[i];
        cJSON *o = cJSON_CreateObject();
        put_str(o, "name", x->name); put_str(o, "value", x->value);
        put_str(o, "domain", x->domain); put_str(o, "path", x->path);
        cJSON_AddBoolToObject(o, "host_only", x->host_only);
        cJSON_AddNumberToObject(o, "expires", (double)x->expires);
        cJSON_AddItemToArray(ck, o);
    }
    char *txt = cJSON_Print(root);
    cJSON_Delete(root);
    if (!txt) { snprintf(err, errcap, "out of memory"); return -1; }

    char *dir = fl_strdup(c->path);
    char *slash = dir ? strrchr(dir, '/') : NULL;
    if (slash && slash != dir) { *slash = 0; mkdir_p(dir); }
    free(dir);
    fl_buf tmpname = {0};
    fl_buf_printf(&tmpname, "%s.tmp.%ld", c->path, (long)getpid());
    int rc = -1;
    int fd = open(tmpname.data, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        size_t len = strlen(txt), off = 0;
        while (off < len) {
            ssize_t w = write(fd, txt + off, len - off);
            if (w <= 0) break;
            off += (size_t)w;
        }
        int ok = off == len && fsync(fd) == 0;
        close(fd);
        if (ok && rename(tmpname.data, c->path) == 0) rc = 0;
        else unlink(tmpname.data);
    }
    if (rc) snprintf(err, errcap, "cannot write %s: %s", c->path, strerror(errno));
    fl_secure_zero(txt, strlen(txt));
    free(txt);
    fl_buf_free(&tmpname);
    return rc;
}
