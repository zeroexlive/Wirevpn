#include "fl_config.h"
#include "fl_spoof.h"
#include "fl_util.h"
#include "cJSON.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const struct { const char *key; size_t off; const char *def; } SPOOF_KEYS[] = {
#define S(k, d) { #k, offsetof(fl_spoof_cfg, k), d }
    S(app_version, FL_SPOOF_APP_VERSION),
    S(build_number, FL_SPOOF_BUILD_NUMBER),
    S(client_source, FL_SPOOF_CLIENT_SOURCE),
    S(os, FL_SPOOF_OS),
    S(os_version, FL_SPOOF_OS_VERSION),
    S(os_release, FL_SPOOF_OS_RELEASE),
    S(brand, FL_SPOOF_BRAND),
    S(model, FL_SPOOF_MODEL),
    S(soc, FL_SPOOF_SOC),
    S(language, FL_SPOOF_LANGUAGE),
    S(ua_platform, FL_SPOOF_UA_PLATFORM),
    S(ua_os_name, FL_SPOOF_UA_OS_NAME),
#undef S
};

static char **spoof_slot(fl_spoof_cfg *s, size_t i) { return (char **)((char *)s + SPOOF_KEYS[i].off); }

const char *fl_spoof_get(const fl_config *c, const char *key) {
    for (size_t i = 0; i < FL_ARRAY_LEN(SPOOF_KEYS); i++) {
        if (strcmp(SPOOF_KEYS[i].key, key)) continue;
        const char *v = c ? *spoof_slot((fl_spoof_cfg *)&c->spoof, i) : NULL;
        return (v && *v) ? v : SPOOF_KEYS[i].def;
    }
    return "";
}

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
    if (!c->device_name || !*c->device_name) {
        static const char al[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        uint8_t r[7];
        char name[32];
        if (fl_random_bytes(r, sizeof r)) return changed;
        size_t p = strlen(FL_SPOOF_DEVICE_NAME_PREFIX);
        memcpy(name, FL_SPOOF_DEVICE_NAME_PREFIX, p);
        for (int i = 0; i < 7; i++) name[p + (size_t)i] = al[r[i] % 36];
        name[p + 7] = 0;
        fl_set_str(&c->device_name, name);
        changed = 1;
    }
    return changed;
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
