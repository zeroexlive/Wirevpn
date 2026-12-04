/* fl_login.c - next.action login state machine. See fl_login.h. */
#include "fl_login.h"
#include "fl_crypto.h"
#include "fl_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void free_strv(char ***v, int *n) {
    for (int i = 0; i < *n; i++) free((*v)[i]);
    free(*v);
    *v = NULL;
    *n = 0;
}

static void strv_from_json(const cJSON *arr, char ***v, int *n) {
    free_strv(v, n);
    if (!cJSON_IsArray(arr)) return;
    int cnt = cJSON_GetArraySize(arr);
    *v = calloc((size_t)(cnt ? cnt : 1), sizeof(char *));
    if (!*v) return;
    const cJSON *e;
    cJSON_ArrayForEach(e, arr) {
        if (cJSON_IsString(e)) (*v)[(*n)++] = fl_strdup(e->valuestring);
    }
}

static void free_users(fl_login *l) {
    for (int i = 0; i < l->user_count; i++) {
        free(l->users[i].uid);
        free(l->users[i].name);
        free(l->users[i].detail);
    }
    free(l->users);
    l->users = NULL;
    l->user_count = 0;
}

void fl_login_init(fl_login *l, fl_client *c) {
    memset(l, 0, sizeof *l);
    l->c = c;
    l->otp_times = 2;
    l->step = (c && c->cfg && c->cfg->company.domain) ? FL_STEP_CHOOSE : FL_STEP_NEED_COMPANY;
}

static void wipe_str(char **p) {
    if (*p) fl_secure_zero(*p, strlen(*p));
    free(*p);
    *p = NULL;
}

/* stop QR/SSO polling and forget its tokens (verifier included) */
static void clear_poll_state(fl_login *l) {
    l->poll_active = 0;
    wipe_str(&l->qr_token);
    wipe_str(&l->sso_token);
    if (l->c && l->c->pkce_verifier) wipe_str(&l->c->pkce_verifier);
}

void fl_login_free(fl_login *l) {
    free(l->login_name); free(l->ldap_name); free(l->last_user);
    free_strv(&l->account_types, &l->account_type_count);
    free(l->account); free(l->account_type); free(l->code_channel);
    free_strv(&l->mfa_types, &l->mfa_count);
    free(l->mfa_email); free(l->mfa_mobile);
    free(l->password_rule);
    free_users(l);
    free(l->link);
    clear_poll_state(l);
    free(l->qr_url);
    free_strv(&l->sso_aliases, &l->sso_alias_count);
    free(l->sso_alias);
    free(l->sso_url);
    memset(l, 0, sizeof *l);
}

const char *fl_login_step_name(fl_login_step s) {
    static const char *N[] = { "need_company", "choose", "code_sent", "mfa", "change_password",
                               "radius_challenge", "select_user", "webview", "done", "error",
                               "qr", "sso" };
    return (unsigned)s < FL_ARRAY_LEN(N) ? N[s] : "?";
}

const char *fl_login_method_name(fl_login_method m) {
    static const char *N[] = { "Password", "Authenticator code", "SMS code", "E-mail code",
                               "LDAP", "RADIUS", "QR code", "SSO" };
    return (unsigned)m < FL_ARRAY_LEN(N) ? N[m] : "?";
}

static void set_msg(fl_login *l, const char *m) { fl_strlcpy(l->message, m ? m : "", sizeof l->message); }

static void goto_step(fl_login *l, fl_login_step s) {
    if (l->step != s) l->prev_step = l->step;
    l->step = s;
}

/* Persist the session (cookies + logged_in) when autosave is on.
 * Returns 0 when saved or when there is nothing to save to, -1 on error. */
static int save_session(fl_login *l, char *err, size_t errcap) {
    fl_client *c = l->c;
    if (!c->autosave || !c->cfg->path) return 0;
    return fl_config_save(c->cfg, err, errcap);
}

static void login_complete(fl_login *l) {
    fl_client *c = l->c;
    clear_poll_state(l);   /* QR/SSO tokens and the PKCE verifier are spent */
    c->cfg->logged_in = 1;
    if (l->account) fl_set_str(&c->cfg->last_account, l->account);
    if (l->account_type) fl_set_str(&c->cfg->last_account_type, l->account_type);
    /* Save the fresh session BEFORE any best-effort follow-up call: the
     * signing-rules fetch below must never be able to lose it. (It used to
     * run first, and a 101 from /api/v1/config/client cleared logged_in in
     * fl_api_call, so the save that followed persisted logged_in=false and
     * the next launch asked for a password again.) */
    char err[160] = "";
    (void)save_session(l, err, sizeof err);
    /* best effort: pick up the server's signing rules (SPEC_VPN §2.3) */
    fl_resp r;
    fl_api_client_config(c, &r);
    fl_resp_free(&r);
    /* The EULA check/sign runs after this, from the UIs
     * (fl_login_eula_check): best effort, and it must never be able to
     * lose the session saved above. */
    c->cfg->logged_in = 1;   /* the login itself just succeeded */
    int save_rc = save_session(l, err, sizeof err);
    goto_step(l, FL_STEP_DONE);
    if (save_rc) {
        char b[320];
        snprintf(b, sizeof b, "Signed in, but the session could not be saved: %s", err);
        set_msg(l, b);
    } else {
        set_msg(l, "Signed in");
    }
}

int fl_login_apply_next(fl_login *l, const cJSON *next) {
    const char *action = fl_json_str(next, "action");
    if (!action) {
        goto_step(l, FL_STEP_ERROR);
        set_msg(l, "server reply has no next.action");
        return FL_ERR_PARSE;
    }
    l->mfa_sent = 0;
    if (!strcmp(action, "main")) {
        /* F3: "main" = signed in, go to the main layout. This follows the
         * user's reference client (github.com/zeroexlive/Vpn), verified on a
         * live tenant. The F1 reading of the renderer bundle (SPEC_CLIENT_API
         * §4) had treated it as "back to the method chooser". */
        login_complete(l);
    } else if (!strcmp(action, "2FA")) {
        strv_from_json(cJSON_GetObjectItemCaseSensitive(next, "auth_list"), &l->mfa_types, &l->mfa_count);
        fl_set_str(&l->mfa_email, fl_json_str(next, "email"));
        fl_set_str(&l->mfa_mobile, fl_json_str(next, "mobile"));
        if (fl_json_str(next, "account")) fl_set_str(&l->account, fl_json_str(next, "account"));
        l->wrong_code_count = 0;
        goto_step(l, FL_STEP_MFA);
    } else if (!strcmp(action, "ChangeInitPassword") || !strcmp(action, "ForgetPassword")) {
        l->is_forget = !strcmp(action, "ForgetPassword");
        const cJSON *rule = cJSON_GetObjectItemCaseSensitive(next, "password_rule");
        if (cJSON_IsString(rule)) fl_set_str(&l->password_rule, rule->valuestring);
        else if (rule) {   /* [U] structure: keep it readable */
            char *t = cJSON_PrintUnformatted(rule);
            fl_set_str(&l->password_rule, t);
            free(t);
        } else fl_set_str(&l->password_rule, NULL);
        l->can_skip = !l->is_forget && fl_json_bool(next, "can_skip", 0);
        goto_step(l, FL_STEP_CHANGE_PASSWORD);
    } else if (!strcmp(action, "RadiusChallenge")) {
        if (fl_json_str(next, "account")) fl_set_str(&l->account, fl_json_str(next, "account"));
        goto_step(l, FL_STEP_RADIUS_CHALLENGE);
    } else if (!strcmp(action, "SelectUser")) {
        free_users(l);
        const cJSON *arr = cJSON_GetObjectItemCaseSensitive(next, "select_user_list");
        int n = cJSON_GetArraySize(arr);
        l->users = calloc((size_t)(n ? n : 1), sizeof *l->users);
        const cJSON *u;
        cJSON_ArrayForEach(u, arr) {
            if (!l->users || !cJSON_IsObject(u)) continue;
            fl_login_user *x = &l->users[l->user_count];
            const cJSON *uid = cJSON_GetObjectItemCaseSensitive(u, "select_uid");
            if (cJSON_IsString(uid)) x->uid = fl_strdup(uid->valuestring);
            else if (cJSON_IsNumber(uid)) {
                char b[32];
                snprintf(b, sizeof b, "%.0f", uid->valuedouble);
                x->uid = fl_strdup(b);
            } else continue;
            const char *nm = fl_json_str(u, "name");
            if (!nm) nm = fl_json_str(u, "user_name");
            if (!nm) nm = fl_json_str(u, "account");
            x->name = fl_strdup(nm ? nm : x->uid);
            const char *d = fl_json_str(u, "email");
            if (!d) d = fl_json_str(u, "mobile");
            if (!d) d = fl_json_str(u, "department");
            x->detail = fl_strdup(d ? d : "");
            l->user_count++;
        }
        goto_step(l, FL_STEP_SELECT_USER);
    } else if (!strcmp(action, "OpenWebview")) {
        fl_set_str(&l->link, fl_json_str(next, "link"));
        goto_step(l, FL_STEP_WEBVIEW);
        set_msg(l, "The server asks you to complete a page in a browser, then sign in again.");
    } else if (!strcmp(action, "GoToLink")) {
        const char *link = fl_json_str(next, "link");
        fl_set_str(&l->link, link);
        if (link && !strcmp(link, "LoginPage")) {
            goto_step(l, FL_STEP_CHOOSE);
            set_msg(l, "Password changed. Sign in with the new password.");
        } else {
            login_complete(l);
        }
    } else if (!strcmp(action, "ForgetPasswordAuth")) {
        goto_step(l, FL_STEP_ERROR);
        set_msg(l, "Password recovery is not supported by this client; use the web portal.");
        return FL_ERR_STATE;
    } else {
        goto_step(l, FL_STEP_ERROR);
        char b[160];
        snprintf(b, sizeof b, "unsupported next.action \"%s\"", action);
        set_msg(l, b);
        return FL_ERR_STATE;
    }
    return FL_OK;
}

/* common tail for every step call: errors stay on the current step */
static int handle(fl_login *l, fl_resp *r) {
    l->last_code = r->code;
    int rc = r->code;
    if (rc == FL_OK) {
        l->poll_active = 0;   /* a QR/SSO poll that lands here is finished */
        const cJSON *next = cJSON_IsObject(r->data) ? cJSON_GetObjectItemCaseSensitive(r->data, "next") : NULL;
        set_msg(l, "");
        if (cJSON_IsObject(next)) rc = fl_login_apply_next(l, next);
        else if (cJSON_IsObject(r->data) && fl_json_str(r->data, "action")) rc = fl_login_apply_next(l, r->data);
        else {
            /* success without next: the server considers the session done */
            login_complete(l);
        }
    } else {
        if (rc == FL_CODE_WRONG_CODE) {
            l->wrong_code_count++;
            char b[512];
            snprintf(b, sizeof b, "%s%s", r->message && *r->message ? r->message : "Wrong code",
                     l->wrong_code_count >= l->otp_times ? " (check the device clock / ask your admin)" : "");
            set_msg(l, b);
        } else if (rc == FL_CODE_SESSION_INVALID) {
            goto_step(l, FL_STEP_CHOOSE);
            set_msg(l, "Session expired. Sign in again.");
        } else {
            char b[512];
            snprintf(b, sizeof b, "%s (code %d)", r->message && *r->message ? r->message : "Request failed", rc);
            set_msg(l, b);
        }
    }
    fl_resp_free(r);
    return rc;
}

int fl_login_set_company(fl_login *l, const char *code) {
    fl_resp r;
    int rc = fl_api_match(l->c, code, &r);
    l->last_code = rc;
    if (rc != FL_OK) {
        char b[512];
        snprintf(b, sizeof b, "%s", r.message && *r.message ? r.message : "Company not found");
        set_msg(l, b);
        fl_resp_free(&r);
        goto_step(l, FL_STEP_NEED_COMPANY);
        return rc;
    }
    fl_resp_free(&r);
    goto_step(l, FL_STEP_CHOOSE);
    return fl_login_start(l);
}

static void add_sso_alias(fl_login *l, const char *alias) {
    if (!alias || !*alias) return;
    for (int i = 0; i < l->sso_alias_count; i++)
        if (!strcmp(l->sso_aliases[i], alias)) return;
    char **n = realloc(l->sso_aliases, sizeof(char *) * (size_t)(l->sso_alias_count + 1));
    if (!n) return;
    l->sso_aliases = n;
    l->sso_aliases[l->sso_alias_count++] = fl_strdup(alias);
    l->method_enabled[FL_METHOD_SSO] = 1;
}

/* A stored session is the logged_in flag OR a session cookie for the tenant
 * host. The cookie check recovers configs written by older builds that saved
 * the cookies but lost the flag, so those users resume without a password. */
static int has_stored_session(fl_client *c) {
    if (c->cfg->logged_in) return 1;
    char *host = NULL, *path = NULL, *query = NULL;
    fl_url_split(c->cfg->company.domain, &host, &path, &query);
    time_t now = (time_t)(c->clock ? c->clock(c->clock_user) : (long long)time(NULL));
    int have = 0;
    for (int i = 0; host && i < c->cfg->jar.count; i++) {
        const fl_cookie *ck = &c->cfg->jar.items[i];
        if (ck->expires && ck->expires <= now) continue;
        if ((!strcmp(ck->name, "vpn-token") || !strcmp(ck->name, "jwt-token")) &&
            fl_jar_get(&c->cfg->jar, host, ck->name) == ck->value)
            have = 1;
    }
    free(host);
    free(path);
    free(query);
    return have;
}

int fl_login_start(fl_login *l) {
    fl_client *c = l->c;
    if (!c->cfg->company.domain) { goto_step(l, FL_STEP_NEED_COMPANY); return FL_ERR_STATE; }
    fl_resp r;
    int session_expired = 0;
    if (has_stored_session(c)) {
        /* stored session: check that it is still alive */
        int was_logged_in = c->cfg->logged_in;
        int rc = fl_api_ping(c, &r);
        long http = r.http_status;
        l->last_code = rc;
        fl_resp_free(&r);
        if (rc == FL_OK) {
            c->cfg->logged_in = 1;
            char err[160] = "";
            if (!was_logged_in && save_session(l, err, sizeof err)) {
                char b[320];
                snprintf(b, sizeof b, "Signed in, but the session could not be saved: %s", err);
                goto_step(l, FL_STEP_DONE);
                set_msg(l, b);
                return FL_OK;
            }
            goto_step(l, FL_STEP_DONE);
            set_msg(l, "Signed in");
            return FL_OK;
        }
        if (rc == FL_CODE_SESSION_INVALID || http == 401 || http == 403 ||
            (http >= 300 && http < 400)) {
            /* the server definitively rejected the session: forget it */
            fl_config_clear_session(c->cfg);
            char err[128];
            save_session(l, err, sizeof err);
            session_expired = 1;
        } else {
            /* Transient failure (network down, 5xx, ...): keep the saved
             * session and go to the main screen. Clearing logged_in here
             * used to destroy a perfectly good session on any hiccup at
             * startup; the gateway list surfaces the error and can retry,
             * and Sign out is still available there. */
            c->cfg->logged_in = was_logged_in;
            goto_step(l, FL_STEP_DONE);
            set_msg(l, "Signed in (session check deferred; saved session kept)");
            return FL_OK;
        }
    }
    int rc = fl_api_login_setting(c, &r);
    l->last_code = rc;
    if (rc != FL_OK) {
        char b[512];
        snprintf(b, sizeof b, "Cannot load login settings: %s (code %d)", r.message ? r.message : "", rc);
        set_msg(l, b);
        fl_resp_free(&r);
        goto_step(l, FL_STEP_CHOOSE);
        /* still offer password login so the user is not stuck */
        memset(l->method_enabled, 0, sizeof l->method_enabled);
        l->method_enabled[FL_METHOD_PASSWORD] = 1;
        return rc;
    }
    const cJSON *d = r.data;
    memset(l->method_enabled, 0, sizeof l->method_enabled);
    fl_set_str(&l->login_name, fl_json_str(d, "login_name"));
    fl_set_str(&l->ldap_name, fl_json_str(d, "login_ldap_name"));
    fl_set_str(&l->last_user, fl_json_str(d, "last_user"));
    strv_from_json(cJSON_GetObjectItemCaseSensitive(d, "login_account"), &l->account_types, &l->account_type_count);
    const cJSON *otp = cJSON_GetObjectItemCaseSensitive(d, "otp_info");
    l->otp_times = fl_json_int(otp, "times", 2);
    if (l->otp_times <= 0) l->otp_times = 2;

    /* login_orders: alias keys, e.g. ["feilian","ldap","radius","lark"];
     * anything else is a third-party SSO provider alias */
    free_strv(&l->sso_aliases, &l->sso_alias_count);
    const cJSON *orders = cJSON_GetObjectItemCaseSensitive(d, "login_orders");
    const cJSON *verify = cJSON_GetObjectItemCaseSensitive(d, "login_verify_type");
    int any = 0;
    const cJSON *e;
    cJSON_ArrayForEach(e, orders) {
        if (!cJSON_IsString(e)) continue;
        const char *k = e->valuestring;
        if (!strcmp(k, "feilian")) {
            int vt = 0;
            const cJSON *v;
            cJSON_ArrayForEach(v, verify) {
                if (!cJSON_IsString(v)) continue;
                vt = 1;
                if (!strcmp(v->valuestring, "password")) l->method_enabled[FL_METHOD_PASSWORD] = 1;
                else if (!strcmp(v->valuestring, "otp")) l->method_enabled[FL_METHOD_OTP] = 1;
                else if (!strcmp(v->valuestring, "mobile")) l->method_enabled[FL_METHOD_SMS] = 1;
                else if (!strcmp(v->valuestring, "email")) l->method_enabled[FL_METHOD_EMAIL] = 1;
            }
            if (!vt) l->method_enabled[FL_METHOD_PASSWORD] = 1;
            any = 1;
        } else if (!strcmp(k, "ldap")) { l->method_enabled[FL_METHOD_LDAP] = 1; any = 1; }
        else if (!strcmp(k, "radius")) { l->method_enabled[FL_METHOD_RADIUS] = 1; any = 1; }
        else { add_sso_alias(l, k); any = 1; }   /* third-party SSO provider */
    }
    /* provider lists some tenants send alongside login_orders [U] */
    static const char *const TPS_KEYS[] = { "tpslogin_list", "tps_list", "third_party_list",
                                            "sso_list", "sso_providers" };
    for (size_t i = 0; i < FL_ARRAY_LEN(TPS_KEYS); i++) {
        const cJSON *arr = cJSON_GetObjectItemCaseSensitive(d, TPS_KEYS[i]);
        const cJSON *it;
        cJSON_ArrayForEach(it, arr) {
            if (cJSON_IsString(it)) add_sso_alias(l, it->valuestring);
            else if (cJSON_IsObject(it)) {
                const char *a = fl_json_str(it, "alias_key");
                if (!a) a = fl_json_str(it, "key");
                if (!a) a = fl_json_str(it, "alias");
                if (!a) a = fl_json_str(it, "provider");
                add_sso_alias(l, a);
            }
        }
    }
    if (fl_json_bool(d, "scan_code_login_enable", 0)) l->method_enabled[FL_METHOD_QR] = 1;
    if (!any) l->method_enabled[FL_METHOD_PASSWORD] = 1;
    fl_resp_free(&r);
    goto_step(l, FL_STEP_CHOOSE);
    set_msg(l, session_expired ? "Session expired. Sign in again." : "");
    return FL_OK;
}

int fl_login_back(fl_login *l) {
    clear_poll_state(l);
    goto_step(l, l->c->cfg->company.domain ? FL_STEP_CHOOSE : FL_STEP_NEED_COMPANY);
    set_msg(l, "");
    return FL_OK;
}

static void remember_account(fl_login *l, const char *type, const char *account) {
    char *t = fl_strdup(account ? account : "");
    fl_trim_inplace(t);
    free(l->account);
    l->account = t;
    fl_set_str(&l->account_type, type);
}

int fl_login_password(fl_login *l, fl_login_method m, const char *account_type, const char *account,
                      const char *password) {
    const char *type = account_type;
    if (m == FL_METHOD_LDAP) type = "ldap";
    else if (m == FL_METHOD_RADIUS) type = "radius";
    else if (!type || !*type) type = "email";   /* primary path: e-mail + password */
    remember_account(l, type, account);
    fl_resp r;
    fl_api_login_password(l->c, type, account, password, &r);
    return handle(l, &r);
}

int fl_login_totp(fl_login *l, const char *account_type, const char *account, const char *code) {
    const char *type = (account_type && *account_type) ? account_type : "email";
    remember_account(l, type, account);
    fl_resp r;
    fl_api_login_verify(l->c, type, "otp", account, code, &r);
    return handle(l, &r);
}

int fl_login_code_send(fl_login *l, fl_login_method m, const char *account) {
    const char *ch = m == FL_METHOD_EMAIL ? "email" : "mobile";
    remember_account(l, ch, account);
    fl_set_str(&l->code_channel, ch);
    fl_resp r;
    int rc = fl_api_login_send(l->c, ch, account, &r);
    l->last_code = rc;
    if (rc == FL_OK) {
        goto_step(l, FL_STEP_CODE_SENT);
        set_msg(l, m == FL_METHOD_EMAIL ? "Code sent to your e-mail" : "Code sent by SMS");
    } else {
        char b[512];
        snprintf(b, sizeof b, "%s (code %d)", r.message && *r.message ? r.message : "Could not send the code", rc);
        set_msg(l, b);
    }
    fl_resp_free(&r);
    return rc;
}

int fl_login_code_verify(fl_login *l, const char *code) {
    if (!l->code_channel) { set_msg(l, "no code was requested"); return FL_ERR_STATE; }
    fl_resp r;
    fl_api_login_verify(l->c, l->code_channel, l->code_channel, l->account, code, &r);
    return handle(l, &r);
}

int fl_login_mfa_send(fl_login *l, const char *mfa_type) {
    fl_resp r;
    int rc = fl_api_mfa_send(l->c, mfa_type, l->account, &r);
    l->last_code = rc;
    if (rc == FL_OK) {
        l->mfa_sent = 1;
        set_msg(l, "Code sent");
    } else {
        char b[512];
        snprintf(b, sizeof b, "%s (code %d)", r.message && *r.message ? r.message : "Could not send the code", rc);
        set_msg(l, b);
    }
    fl_resp_free(&r);
    return rc;
}

int fl_login_mfa_verify(fl_login *l, const char *mfa_type, const char *code) {
    fl_resp r;
    fl_api_mfa_verify(l->c, mfa_type, l->account, code, &r);
    return handle(l, &r);
}

int fl_login_select_user(fl_login *l, int index) {
    if (index < 0 || index >= l->user_count) { set_msg(l, "no such account"); return FL_ERR_STATE; }
    fl_resp r;
    fl_api_login_select(l->c, l->users[index].uid, &r);
    return handle(l, &r);
}

int fl_login_change_password(fl_login *l, const char *new_password) {
    fl_resp r;
    cJSON *fields = cJSON_CreateObject();
    /* [U] exact reset form fields; the account is the obvious one */
    if (l->account) cJSON_AddStringToObject(fields, "account", l->account);
    fl_api_password_reset(l->c, fields, new_password, &r);
    cJSON_Delete(fields);
    return handle(l, &r);
}

int fl_login_skip_change_password(fl_login *l) {
    if (!l->can_skip) { set_msg(l, "the server does not allow skipping"); return FL_ERR_STATE; }
    fl_resp r;
    fl_api_login_skip(l->c, &r);
    return handle(l, &r);
}

int fl_login_radius_answer(fl_login *l, const char *answer) {
    /* [U] the challenge form's field names are not known; "code" is a guess. */
    cJSON *f = cJSON_CreateObject();
    cJSON_AddStringToObject(f, "code", answer ? answer : "");
    fl_resp r;
    fl_api_radius_challenge(l->c, f, l->account, &r);
    cJSON_Delete(f);
    return handle(l, &r);
}

/* ------------------------------------------------------------ QR / SSO polling */

static long long now_s(fl_login *l) {
    return l->c->clock ? l->c->clock(l->c->clock_user) : (long long)time(NULL);
}

static const char *json_str_any(const cJSON *o, const char *const *keys, size_t n) {
    if (!cJSON_IsObject(o)) return NULL;
    for (size_t i = 0; i < n; i++) {
        const char *v = fl_json_str(o, keys[i]);
        if (v && *v) return v;
    }
    return NULL;
}

/* poll replies are [U]: result/status/state, values ensure/success/alert
 * per the spec notes, with the obvious synonyms tolerated */
static const char *poll_result(const cJSON *data) {
    static const char *const KEYS[] = { "result", "status", "state", "login_status", "check_result" };
    if (cJSON_IsString(data)) return data->valuestring;
    return json_str_any(data, KEYS, FL_ARRAY_LEN(KEYS));
}

static int result_in(const char *r, const char *const *vals, size_t n) {
    if (!r) return 0;
    for (size_t i = 0; i < n; i++)
        if (!fl_strcasecmp(r, vals[i])) return 1;
    return 0;
}

static int result_success(const char *r) {
    static const char *const V[] = { "success", "succeed", "ok", "done", "confirmed", "login_success", "main" };
    return result_in(r, V, FL_ARRAY_LEN(V));
}

static int result_alert(const char *r) {
    static const char *const V[] = { "alert", "expired", "expire", "cancel", "cancelled", "canceled",
                                     "rejected", "fail", "failed", "failure", "error", "invalid", "timeout" };
    return result_in(r, V, FL_ARRAY_LEN(V));
}

static int has_next(const fl_resp *r) {
    return cJSON_IsObject(r->data) &&
           (cJSON_IsObject(cJSON_GetObjectItemCaseSensitive(r->data, "next")) ||
            fl_json_str(r->data, "action") != NULL);
}

static int qr_fetch(fl_login *l, int refreshed) {
    fl_resp r;
    int rc = fl_api_qr_token(l->c, &r);
    l->last_code = rc;
    static const char *const TOK_KEYS[] = { "token", "login_token", "qr_token", "code_token" };
    static const char *const URL_KEYS[] = { "scan_code_login_url", "qr_url", "scan_url", "login_url", "url" };
    const char *token = json_str_any(r.data, TOK_KEYS, FL_ARRAY_LEN(TOK_KEYS));
    const char *url = json_str_any(r.data, URL_KEYS, FL_ARRAY_LEN(URL_KEYS));
    if (rc != FL_OK || !token) {
        char b[512];
        snprintf(b, sizeof b, "Could not get a QR code: %s (code %d)",
                 r.message && *r.message ? r.message : "no token in reply", rc == FL_OK ? FL_ERR_PARSE : rc);
        set_msg(l, b);
        fl_resp_free(&r);
        l->poll_active = 0;
        if (l->step != FL_STEP_QR) goto_step(l, FL_STEP_CHOOSE);
        return rc == FL_OK ? FL_ERR_PARSE : rc;
    }
    wipe_str(&l->qr_token);
    l->qr_token = fl_strdup(token);
    fl_buf b = {0};
    if (url && strstr(url, "token=")) {
        fl_buf_puts(&b, url);
    } else if (url) {
        char *et = fl_url_query_escape(token);
        fl_buf_printf(&b, "%s%ctoken=%s", url, strchr(url, '?') ? '&' : '?', et ? et : "");
        free(et);
    } else {
        fl_buf_puts(&b, token);   /* no scan URL in the reply: show the token itself */
    }
    free(l->qr_url);
    l->qr_url = fl_buf_steal(&b);
    fl_set_str(&l->link, l->qr_url);
    l->qr_issued_at = now_s(l);
    l->poll_active = 1;
    goto_step(l, FL_STEP_QR);
    set_msg(l, refreshed ? "A new QR code is shown. Scan it with the FeiLian app."
                         : "Scan the QR code with the FeiLian app.");
    fl_resp_free(&r);
    return FL_OK;
}

int fl_login_qr_start(fl_login *l) {
    if (!l->c->cfg->company.domain) { goto_step(l, FL_STEP_NEED_COMPANY); return FL_ERR_STATE; }
    return qr_fetch(l, 0);
}

int fl_login_qr_refresh(fl_login *l) {
    if (!l->c->cfg->company.domain) { goto_step(l, FL_STEP_NEED_COMPANY); return FL_ERR_STATE; }
    return qr_fetch(l, 1);
}

int fl_login_qr_poll(fl_login *l) {
    if (l->step != FL_STEP_QR || !l->qr_token) return FL_ERR_STATE;
    if (now_s(l) - l->qr_issued_at >= 60) return qr_fetch(l, 1);   /* refresh after 60 s */
    fl_resp r;
    int rc = fl_api_qr_check(l->c, l->qr_token, &r);
    l->last_code = rc;
    if (rc != FL_OK) {
        /* transient: keep waiting; the 60 s refresh bounds a dead endpoint */
        set_msg(l, "Waiting for scan… (check failed, retrying)");
        fl_resp_free(&r);
        return FL_OK;
    }
    const char *result = poll_result(r.data);
    if (has_next(&r) || result_success(result)) return handle(l, &r);
    if (result_alert(result)) {
        char msg[256] = "";
        const char *m = json_str_any(r.data, (const char *const[]){ "message", "msg", "alert" }, 3);
        if (!m && r.message && *r.message) m = r.message;
        if (m) fl_strlcpy(msg, m, sizeof msg);
        fl_resp_free(&r);
        int frc = qr_fetch(l, 1);   /* expired/rejected: show a fresh code */
        if (frc == FL_OK && msg[0]) set_msg(l, msg);
        return frc;
    }
    static const char *const SCANNED[] = { "ensure", "scanned", "scan", "confirm", "need_confirm" };
    set_msg(l, result_in(result, SCANNED, FL_ARRAY_LEN(SCANNED))
                   ? "Scanned — confirm the sign-in on your phone."
                   : "Waiting for scan…");
    fl_resp_free(&r);
    return FL_OK;
}

int fl_login_sso_start(fl_login *l, const char *alias_key) {
    if (!l->c->cfg->company.domain) { goto_step(l, FL_STEP_NEED_COMPANY); return FL_ERR_STATE; }
    const char *alias = (alias_key && *alias_key) ? alias_key
                        : (l->sso_alias_count ? l->sso_aliases[0] : NULL);
    char *verifier = fl_pkce_verifier();
    char *challenge = verifier ? fl_pkce_challenge(verifier) : NULL;
    if (!verifier || !challenge) {
        free(verifier);
        free(challenge);
        set_msg(l, "Could not create a PKCE verifier.");
        l->last_code = FL_ERR_STATE;
        return FL_ERR_STATE;
    }
    if (l->c->pkce_verifier) wipe_str(&l->c->pkce_verifier);
    l->c->pkce_verifier = verifier;
    fl_set_str(&l->sso_alias, alias);
    fl_resp r;
    int rc = fl_api_sso_link(l->c, alias, challenge, &r);
    free(challenge);
    l->last_code = rc;
    static const char *const URL_KEYS[] = { "login_url", "url", "link", "redirect_url", "auth_url" };
    static const char *const TOK_KEYS[] = { "token", "login_token", "poll_token", "state" };
    const char *url = json_str_any(r.data, URL_KEYS, FL_ARRAY_LEN(URL_KEYS));
    const char *token = json_str_any(r.data, TOK_KEYS, FL_ARRAY_LEN(TOK_KEYS));
    const char *ralias = fl_json_str(r.data, "alias_key");
    if (rc != FL_OK || !url) {
        char b[512];
        snprintf(b, sizeof b, "Could not start single sign-on: %s (code %d)",
                 r.message && *r.message ? r.message : "no login_url in reply",
                 rc == FL_OK ? FL_ERR_PARSE : rc);
        set_msg(l, b);
        fl_resp_free(&r);
        l->poll_active = 0;
        goto_step(l, FL_STEP_CHOOSE);
        return rc == FL_OK ? FL_ERR_PARSE : rc;
    }
    if (ralias) fl_set_str(&l->sso_alias, ralias);
    free(l->sso_url);
    l->sso_url = fl_strdup(url);
    fl_set_str(&l->link, l->sso_url);
    wipe_str(&l->sso_token);
    l->sso_token = fl_strdup(token);
    l->sso_started_at = now_s(l);
    l->poll_active = token != NULL;
    goto_step(l, FL_STEP_SSO);
    set_msg(l, token ? "Open the SSO link in your browser and sign in there."
                     : "Open the SSO link in your browser, then paste the callback URL here.");
    fl_resp_free(&r);
    return FL_OK;
}

int fl_login_sso_poll(fl_login *l) {
    if (l->step != FL_STEP_SSO || !l->sso_token) return FL_ERR_STATE;
    if (now_s(l) - l->sso_started_at > 300) {
        l->poll_active = 0;
        goto_step(l, FL_STEP_CHOOSE);
        set_msg(l, "Single sign-on timed out. Try again.");
        l->last_code = FL_ERR_STATE;
        return FL_ERR_STATE;
    }
    fl_resp r;
    int rc = fl_api_sso_token_check(l->c, l->sso_token, &r);
    l->last_code = rc;
    if (rc != FL_OK) {
        set_msg(l, "Waiting for browser sign-in… (check failed, retrying)");
        fl_resp_free(&r);
        return FL_OK;
    }
    const char *result = poll_result(r.data);
    if (has_next(&r) || result_success(result)) return handle(l, &r);
    if (result_alert(result)) {
        const char *m = json_str_any(r.data, (const char *const[]){ "message", "msg", "alert" }, 3);
        set_msg(l, m ? m : "Single sign-on was rejected or expired. Go back and try again.");
        l->poll_active = 0;
        fl_resp_free(&r);
        return FL_OK;
    }
    set_msg(l, "Waiting for browser sign-in…");
    fl_resp_free(&r);
    return FL_OK;
}

static void url_decode_inplace(char *s) {
    char *w = s;
    for (char *p = s; *p; p++) {
        if (*p == '%' && p[1] && p[2]) {
            char h[3] = { p[1], p[2], 0 };
            char *end = NULL;
            long v = strtol(h, &end, 16);
            if (end && !*end) { *w++ = (char)v; p += 2; continue; }
        }
        *w++ = *p == '+' ? ' ' : *p;
    }
    *w = 0;
}

int fl_login_sso_callback_url(fl_login *l, const char *url) {
    if (!url || !*url) { set_msg(l, "Paste the corplink:// callback URL."); return FL_ERR_STATE; }
    if (!l->c->pkce_verifier) {
        set_msg(l, "Start single sign-on first, then paste the callback URL.");
        return FL_ERR_STATE;
    }
    char *copy = fl_strdup(url);
    if (!copy) return FL_ERR_STATE;
    fl_trim_inplace(copy);
    char *code = NULL, *state = NULL, *alias = NULL;
    char *q = strchr(copy, '?');
    char *save = NULL;
    for (char *pair = strtok_r(q ? q + 1 : copy, "&", &save); pair; pair = strtok_r(NULL, "&", &save)) {
        char *eq = strchr(pair, '=');
        if (!eq) continue;
        *eq = 0;
        url_decode_inplace(pair);
        url_decode_inplace(eq + 1);
        if (!strcmp(pair, "code")) code = eq + 1;
        else if (!strcmp(pair, "state")) state = eq + 1;
        else if (!strcmp(pair, "alias_key")) alias = eq + 1;
    }
    if (!code || !*code) {
        set_msg(l, "That callback URL has no code.");
        free(copy);
        return FL_ERR_STATE;
    }
    fl_resp r;
    int rc = fl_api_sso_callback(l->c, code, state ? state : "",
                                 alias && *alias ? alias : (l->sso_alias ? l->sso_alias : ""),
                                 l->c->pkce_verifier, &r);
    free(copy);
    l->last_code = rc;
    if (rc == FL_OK && (has_next(&r) || result_success(poll_result(r.data)) || !poll_result(r.data)))
        return handle(l, &r);
    if (rc == FL_OK) {   /* server still pending: keep polling */
        set_msg(l, "Waiting for browser sign-in…");
        fl_resp_free(&r);
        return FL_OK;
    }
    char b[512];
    snprintf(b, sizeof b, "Single sign-on callback failed: %s (code %d)",
             r.message && *r.message ? r.message : "request failed", rc);
    set_msg(l, b);
    fl_resp_free(&r);
    return rc;
}

/* ------------------------------------------------------------ EULA check/sign */

/* agreement list inside a reply, wherever the tenant put it [U] */
static const cJSON *agreement_items(const cJSON *data) {
    if (cJSON_IsArray(data)) return data;
    if (!cJSON_IsObject(data)) return NULL;
    static const char *const KEYS[] = { "list", "signlist", "sign_list", "agreements",
                                        "agreement_list", "items", "unsigned", "unsigned_list" };
    for (size_t i = 0; i < FL_ARRAY_LEN(KEYS); i++) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(data, KEYS[i]);
        if (cJSON_IsArray(v)) return v;
    }
    const cJSON *inner = cJSON_GetObjectItemCaseSensitive(data, "data");
    if (inner && inner != data) return agreement_items(inner);
    return NULL;
}

static const cJSON *agreement_id(const cJSON *item) {
    static const char *const KEYS[] = { "id", "agreement_id", "agreementId", "aid" };
    if (cJSON_IsNumber(item) || cJSON_IsString(item)) return item;
    if (!cJSON_IsObject(item)) return NULL;
    for (size_t i = 0; i < FL_ARRAY_LEN(KEYS); i++) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(item, KEYS[i]);
        if (cJSON_IsNumber(v) || (cJSON_IsString(v) && *v->valuestring)) return v;
    }
    return NULL;
}

/* 1 = explicitly unsigned, -1 = explicitly signed, 0 = no marker [U] */
static int agreement_unsigned_mark(const cJSON *item) {
    if (!cJSON_IsObject(item)) return 0;
    static const char *const SIGNED_BOOL[] = { "signed", "is_signed", "has_signed", "is_sign", "agreed" };
    for (size_t i = 0; i < FL_ARRAY_LEN(SIGNED_BOOL); i++) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(item, SIGNED_BOOL[i]);
        if (cJSON_IsBool(v)) return cJSON_IsTrue(v) ? -1 : 1;
        if (cJSON_IsNumber(v)) return v->valuedouble != 0 ? -1 : 1;
    }
    static const char *const NEED_BOOL[] = { "need_sign", "unsigned", "need_agree", "must_sign" };
    for (size_t i = 0; i < FL_ARRAY_LEN(NEED_BOOL); i++) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(item, NEED_BOOL[i]);
        if (cJSON_IsBool(v)) return cJSON_IsTrue(v) ? 1 : -1;
        if (cJSON_IsNumber(v)) return v->valuedouble != 0 ? 1 : -1;
    }
    static const char *const STATUS_KEYS[] = { "status", "sign_status", "agree_status", "state" };
    static const char *const SIGNED_V[] = { "signed", "agree", "agreed", "done", "1", "true" };
    static const char *const UNSIGNED_V[] = { "unsigned", "not_signed", "pending", "need_sign", "0", "false" };
    for (size_t i = 0; i < FL_ARRAY_LEN(STATUS_KEYS); i++) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(item, STATUS_KEYS[i]);
        if (cJSON_IsString(v)) {
            if (result_in(v->valuestring, SIGNED_V, FL_ARRAY_LEN(SIGNED_V))) return -1;
            if (result_in(v->valuestring, UNSIGNED_V, FL_ARRAY_LEN(UNSIGNED_V))) return 1;
        } else if (cJSON_IsNumber(v)) {
            return v->valuedouble != 0 ? -1 : 1;
        }
    }
    return 0;
}

/* collect unsigned agreement ids into a cJSON array (deduped).
 * require_explicit: only items marked unsigned (config replies);
 * otherwise unmarked items count too (the signlist itself). */
static void collect_unsigned(const cJSON *data, int require_explicit, cJSON *ids) {
    const cJSON *items = agreement_items(data);
    const cJSON *it;
    cJSON_ArrayForEach(it, items) {
        int mark = agreement_unsigned_mark(it);
        if (mark < 0 || (require_explicit && mark == 0)) continue;
        const cJSON *id = agreement_id(it);
        if (!id) continue;
        int dup = 0;
        const cJSON *e;
        cJSON_ArrayForEach(e, ids) {
            if (cJSON_IsNumber(e) && cJSON_IsNumber(id) && e->valuedouble == id->valuedouble) dup = 1;
            if (cJSON_IsString(e) && cJSON_IsString(id) && !strcmp(e->valuestring, id->valuestring)) dup = 1;
        }
        if (!dup) cJSON_AddItemToArray(ids, cJSON_Duplicate(id, 1));
    }
}

static int agreement_disabled(const cJSON *data) {
    if (!cJSON_IsObject(data)) return 0;
    static const char *const KEYS[] = { "enable", "enabled", "agreement_enable", "eula_enable" };
    for (size_t i = 0; i < FL_ARRAY_LEN(KEYS); i++) {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(data, KEYS[i]);
        if (cJSON_IsBool(v) && !cJSON_IsTrue(v)) return 1;
        if (cJSON_IsNumber(v) && v->valuedouble == 0) return 1;
    }
    const cJSON *inner = cJSON_GetObjectItemCaseSensitive(data, "agreement");
    return inner && inner != data ? agreement_disabled(inner) : 0;
}

int fl_login_eula_check(fl_login *l) {
    if (!l || !l->c || !l->c->cfg->company.domain) return FL_OK;
    int was_logged_in = l->c->cfg->logged_in;
    l->eula_checked = 1;
    l->eula_unsigned = 0;
    l->eula_signed = 0;
    cJSON *ids = cJSON_CreateArray();

    fl_resp r;
    int rc = fl_api_agreement_config(l->c, &r);
    l->last_code = rc;
    int disabled = rc == FL_OK && agreement_disabled(r.data);
    if (rc == FL_OK && !disabled) collect_unsigned(r.data, 1, ids);
    fl_resp_free(&r);

    if (!disabled) {
        rc = fl_api_agreement_signlist(l->c, &r);
        l->last_code = rc;
        if (rc == FL_OK) collect_unsigned(r.data, 0, ids);
        fl_resp_free(&r);
    }

    l->eula_unsigned = cJSON_GetArraySize(ids);
    if (l->eula_unsigned > 0) {
        /* schema [U]: send the ids in the plausible shapes; a tolerant
         * server picks the one it binds, unknown fields are ignored */
        cJSON *body = cJSON_CreateObject();
        cJSON_AddItemToObject(body, "agreement_ids", cJSON_Duplicate(ids, 1));
        cJSON_AddItemToObject(body, "ids", cJSON_Duplicate(ids, 1));
        cJSON *sign_list = cJSON_AddArrayToObject(body, "sign_list");
        const cJSON *id;
        cJSON_ArrayForEach(id, ids) {
            cJSON *o = cJSON_CreateObject();
            cJSON_AddItemToObject(o, "id", cJSON_Duplicate(id, 1));
            cJSON_AddItemToObject(o, "agreement_id", cJSON_Duplicate(id, 1));
            cJSON_AddItemToArray(sign_list, o);
        }
        cJSON_AddStringToObject(body, "login_scene", FL_LOGIN_SCENE);
        rc = fl_api_agreement_sign(l->c, body, &r);
        l->last_code = rc;
        if (rc == FL_OK) l->eula_signed = l->eula_unsigned;
        fl_resp_free(&r);
        cJSON_Delete(body);
    }
    cJSON_Delete(ids);

    /* never block or undo the login: restore the session flag a 101 from
     * an agreement endpoint may have cleared, and persist that */
    if (l->c->cfg->logged_in != was_logged_in) {
        l->c->cfg->logged_in = was_logged_in;
        char err[128];
        save_session(l, err, sizeof err);
    }
    if (l->eula_signed > 0 && (!l->message[0] || !strcmp(l->message, "Signed in")))
        set_msg(l, l->eula_signed == 1 ? "Signed in · agreement signed"
                                       : "Signed in · agreements signed");
    return FL_OK;
}

int fl_login_logout(fl_login *l) {
    clear_poll_state(l);
    fl_resp r;
    int rc = fl_api_logout(l->c, &r);
    fl_resp_free(&r);
    goto_step(l, FL_STEP_CHOOSE);
    set_msg(l, rc == FL_OK ? "Signed out" : "Signed out locally (server logout failed)");
    return rc;
}
