/* fl_ui.c - CUI screens. See fl_ui.h. */
#include "fl_ui.h"
#include "fl_qr.h"
#include "fl_spoof.h"
#include "fl_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void prefer_email(fl_ui_state *s);

/* ------------------------------------------------------------ worker jobs */

static int vpn_job(fl_ui_state *s) {
    if (s->job == FL_JOB_VPN_DISCONNECT) { fl_vpn_disconnect(&s->tunnel); return FL_OK; }
    /* FL_JOB_VPN_CONNECT */
    if (s->conn_index < 0 || s->conn_index >= s->vpn.count) return FL_ERR_STATE;
    fl_vpn_opts o;
    if (s->test_opts) o = *s->test_opts;
    else fl_vpn_opts_init(&o);
    o.full = s->mode_idx == 1;
    o.protocol = s->proto_idx == 1 ? FL_WG_PROTO_UDP : s->proto_idx == 2 ? FL_WG_PROTO_TCP
               : s->proto_idx == 3 ? FL_WG_PROTO_AUTO : -1;
    o.otp = s->job_b[0] ? s->job_b : NULL;
    o.not_auto = 1;
    o.mode = s->cfg.vpn_mode;
    o.proxy_listen = s->cfg.proxy_listen;
    if (!s->test_opts) o.proxy_port = s->cfg.proxy_port;
    o.proxy_direct = s->cfg.proxy_direct;
    return fl_vpn_connect(&s->tunnel, &s->vpn.nodes[s->conn_index], &o) == 0 ? FL_OK : FL_ERR_STATE;
}

static void run_job(void *p) {
    fl_ui_state *s = p;
    fl_login *l = &s->login;
    int rc = FL_OK;
    if (s->job == FL_JOB_VPN_CONNECT || s->job == FL_JOB_VPN_DISCONNECT) {
        /* fl_vpn takes the client lock itself around its HTTP calls */
        rc = vpn_job(s);
        fl_secure_zero(s->job_b, sizeof s->job_b);
        s->job_rc = rc;
        return;
    }
    /* every other job shares the fl_client with the /vpn/report thread */
    if (s->tunnel_ok) fl_vpn_lock_client(&s->tunnel);
    if (s->job == FL_JOB_LOGOUT && s->tunnel_ok) {
        fl_vpn_unlock_client(&s->tunnel);
        fl_vpn_disconnect(&s->tunnel);          /* sign-out ends the tunnel first */
        fl_vpn_lock_client(&s->tunnel);
    }
    switch (s->job) {
    case FL_JOB_COMPANY:     rc = fl_login_set_company(l, s->job_a); break;
    case FL_JOB_START:       rc = fl_login_start(l); break;
    case FL_JOB_PASSWORD:    rc = fl_login_password(l, (fl_login_method)s->job_method, s->job_c, s->job_a, s->job_b); break;
    case FL_JOB_TOTP:        rc = fl_login_totp(l, s->job_c, s->job_a, s->job_b); break;
    case FL_JOB_CODE_SEND:   rc = fl_login_code_send(l, (fl_login_method)s->job_method, s->job_a); break;
    case FL_JOB_CODE_VERIFY: rc = fl_login_code_verify(l, s->job_b); break;
    case FL_JOB_MFA_SEND:    rc = fl_login_mfa_send(l, s->job_a); break;
    case FL_JOB_MFA_VERIFY:  rc = fl_login_mfa_verify(l, s->job_a, s->job_b); break;
    case FL_JOB_SELECT:      rc = fl_login_select_user(l, s->job_index); break;
    case FL_JOB_CHANGE_PW:   rc = fl_login_change_password(l, s->job_b); break;
    case FL_JOB_SKIP_PW:     rc = fl_login_skip_change_password(l); break;
    case FL_JOB_RADIUS:      rc = fl_login_radius_answer(l, s->job_b); break;
    case FL_JOB_QR_START:    rc = fl_login_qr_start(l); break;
    case FL_JOB_QR_POLL:     rc = fl_login_qr_poll(l); break;
    case FL_JOB_QR_REFRESH:  rc = fl_login_qr_refresh(l); break;
    case FL_JOB_SSO_START:   rc = fl_login_sso_start(l, s->job_a[0] ? s->job_a : NULL); break;
    case FL_JOB_SSO_POLL:    rc = fl_login_sso_poll(l); break;
    case FL_JOB_SSO_CALLBACK: rc = fl_login_sso_callback_url(l, s->job_a); break;
    case FL_JOB_EULA:        rc = fl_login_eula_check(l); break;
    case FL_JOB_LOGOUT:      rc = fl_login_logout(l); break;
    case FL_JOB_VPN_LIST: {
        fl_resp r;
        fl_vpn_list_free(&s->vpn);
        rc = fl_api_vpn_list(&s->client, &s->vpn, &r);
        if (rc != FL_OK) {
            snprintf(l->message, sizeof l->message, "Gateway list failed: %s (code %d)", r.message ? r.message : "", rc);
            if (rc == FL_CODE_SESSION_INVALID) l->step = FL_STEP_CHOOSE;
        } else {
            snprintf(l->message, sizeof l->message, "%d gateway%s", s->vpn.count, s->vpn.count == 1 ? "" : "s");
        }
        fl_resp_free(&r);
        break;
    }
    case FL_JOB_VPN_CONNECT:
    case FL_JOB_VPN_DISCONNECT:
    case FL_JOB_NONE: break;
    }
    if (s->tunnel_ok) fl_vpn_unlock_client(&s->tunnel);
    /* secrets never outlive the job */
    fl_secure_zero(s->job_b, sizeof s->job_b);
    s->job_rc = rc;
}

static void refresh_labels(fl_ui_state *s) {
    const fl_company *co = &s->cfg.company;
    if (co->domain)
        snprintf(s->tenant_label, sizeof s->tenant_label, "%s  ·  %s", co->name ? co->name : (co->code ? co->code : ""),
                 co->domain);
    else
        s->tenant_label[0] = 0;
    fl_strlcpy(s->status, s->login.message, sizeof s->status);
    fl_strlcpy(s->warn, s->client.warn, sizeof s->warn);
    /* UI-owned copy of the QR/SSO link, safe to draw while a poll runs */
    const char *pl = s->login.step == FL_STEP_QR ? s->login.qr_url
                   : s->login.step == FL_STEP_SSO ? s->login.sso_url : NULL;
    fl_strlcpy(s->poll_link, pl ? pl : "", sizeof s->poll_link);
}

static int submit(fl_ui_state *s, fl_job_kind k) {
    if (!s->worker_ok) return -1;
    s->job = k;
    if (fl_worker_submit(&s->worker, run_job, s)) return -1;
    /* VPN jobs report through the tunnel panel; poll jobs keep the
     * waiting status (and the link) on screen */
    if (k != FL_JOB_VPN_CONNECT && k != FL_JOB_VPN_DISCONNECT &&
        k != FL_JOB_QR_POLL && k != FL_JOB_SSO_POLL)
        fl_strlcpy(s->status, "Working…", sizeof s->status);
    return 0;
}

static void after_job(fl_ui_state *s) {
    fl_job_kind k = s->job;
    s->job = FL_JOB_NONE;
    if (k == FL_JOB_VPN_CONNECT || k == FL_JOB_VPN_DISCONNECT) {
        fl_secure_zero(s->in_otp, sizeof s->in_otp);
        return;   /* the tunnel panel reports the outcome; keep the login status line */
    }
    if (s->login.step == FL_STEP_DONE && k != FL_JOB_VPN_LIST && k != FL_JOB_LOGOUT &&
        k != FL_JOB_EULA) {
        /* just signed in (or session resumed): EULA check/sign first
         * (best effort), then load gateways */
        refresh_labels(s);
        submit(s, FL_JOB_EULA);
        return;
    }
    if (s->login.step == FL_STEP_DONE && k == FL_JOB_EULA) {
        refresh_labels(s);
        s->vpn_loaded = 0;
        submit(s, FL_JOB_VPN_LIST);
        return;
    }
    if ((s->login.step == FL_STEP_QR || s->login.step == FL_STEP_SSO) && s->login.poll_active)
        s->poll_next = (long long)time(NULL) + (s->login.step == FL_STEP_QR ? 2 : 1);
    if (k == FL_JOB_COMPANY || k == FL_JOB_START) prefer_email(s);
    if (k == FL_JOB_VPN_LIST) s->vpn_loaded = 1;
    if (k == FL_JOB_LOGOUT) { fl_vpn_list_free(&s->vpn); s->vpn_loaded = 0; }
    refresh_labels(s);
}

/* ------------------------------------------------------------ init */

int fl_ui_init(fl_ui_state *s, const char *config_path, fl_transport tr, char *err, size_t errcap) {
    memset(s, 0, sizeof *s);
    fl_config_init(&s->cfg);
    if (fl_config_load(&s->cfg, config_path, err, errcap)) return -1;
    if (fl_config_ensure_device(&s->cfg)) fl_config_save(&s->cfg, err, errcap);
    fl_client_init(&s->client, &s->cfg, tr);
    s->client.autosave = 1;
    if (fl_client_load_sign_secret(&s->client) < 0)
        snprintf(s->warn, sizeof s->warn, "signing secret is malformed (use base64:, hex: or raw text)");
    fl_login_init(&s->login, &s->client);
    fl_vpn_init(&s->tunnel, &s->client);
    s->tunnel_ok = 1;
    s->conn_index = -1;
    s->worker_ok = fl_worker_start(&s->worker) == 0;
    if (s->cfg.company.code) fl_strlcpy(s->in_company, s->cfg.company.code, sizeof s->in_company);
    if (s->cfg.last_account) fl_strlcpy(s->in_account, s->cfg.last_account, sizeof s->in_account);
    s->os_idx = fl_config_os(&s->cfg);
    s->vmode_idx = s->cfg.vpn_mode == FL_MODE_PROXY ? 1 : 0;
    snprintf(s->in_proxy_port, sizeof s->in_proxy_port, "%d", s->cfg.proxy_port);
    if (s->cfg.upstream_proxy) fl_strlcpy(s->in_upstream, s->cfg.upstream_proxy, sizeof s->in_upstream);
    refresh_labels(s);
    if (s->cfg.company.domain) submit(s, FL_JOB_START);
    return 0;
}

void fl_ui_shutdown(fl_ui_state *s) {
    fl_worker_stop(&s->worker);
    if (s->tunnel_ok) { fl_vpn_free(&s->tunnel); s->tunnel_ok = 0; }   /* disconnects: restores routes/DNS */
    /* Persist the final session state (rotated cookies, logged_in) so the
     * next launch resumes instead of asking for a password again. */
    if (s->cfg.path) {
        char err[160] = "";
        if (fl_config_save(&s->cfg, err, sizeof err))
            fprintf(stderr, "corplink-cui: session could not be saved: %s\n", err);
    }
    fl_vpn_list_free(&s->vpn);
    fl_login_free(&s->login);
    fl_client_free(&s->client);
    fl_secure_zero(s->in_secret, sizeof s->in_secret);
    fl_secure_zero(s->in_secret2, sizeof s->in_secret2);
    fl_secure_zero(s->in_upstream, sizeof s->in_upstream);
    fl_secure_zero(s->in_callback, sizeof s->in_callback);
    fl_config_free(&s->cfg);
}

/* ------------------------------------------------------------ helpers */

static void wipe_inputs(fl_ui_state *s) {
    fl_secure_zero(s->in_secret, sizeof s->in_secret);
    fl_secure_zero(s->in_secret2, sizeof s->in_secret2);
    s->in_code[0] = 0;
}

static void status_line(cui_ctx *ui, fl_ui_state *s) {
    if (s->status[0]) {
        int bad = strstr(s->status, "code ") != NULL || strstr(s->status, "fail") != NULL ||
                  strstr(s->status, "not ") != NULL;
        cui_alert(ui, s->status, .tone = bad ? CUI_TONE_DANGER : CUI_TONE_INFO);
    }
    if (s->warn[0]) cui_alert(ui, "Warning", .description = s->warn, .tone = CUI_TONE_WARNING);
}

/* ------------------------------------------------------------ screens */

static const char *const OS_LABELS[FL_OS_COUNT] = { "Windows", "macOS", "Android" };

/* reported-OS selector (spoofed identity; never the real system) */
static void os_selector(cui_ctx *ui, fl_ui_state *s) {
    int before = s->os_idx;
    cui_row(ui, .gap = 8) {
        cui_label(ui, "Report this device as");
        cui_segmented(ui, "os", OS_LABELS, FL_OS_COUNT, &s->os_idx);
    }
    if (s->os_idx != before) {
        if (s->os_idx < 0 || s->os_idx >= FL_OS_COUNT) s->os_idx = FL_OS_WINDOWS;
        if (fl_config_set_os(&s->cfg, s->os_idx) && s->cfg.path) {
            char err[128];
            fl_config_save(&s->cfg, err, sizeof err);
        }
    }
}

static void screen_company(cui_ctx *ui, fl_ui_state *s) {
    cui_heading(ui, "Enter your company code", 2);
    cui_secondary(ui, "Your administrator gives you a company code (optionally code/unit).");
    os_selector(ui, s);
    int f = cui_input(ui, "company", s->in_company, sizeof s->in_company, .label = "Company code",
                      .placeholder = "e.g. acme", .autofocus = true);
    bool go = cui_button(ui, "Continue", .variant = CUI_BUTTON_PRIMARY, .disabled = !s->in_company[0]);
    if ((go || (f & CUI_SUBMITTED)) && s->in_company[0]) {
        fl_strlcpy(s->job_a, s->in_company, sizeof s->job_a);
        submit(s, FL_JOB_COMPANY);
    }
}

typedef struct method_tab { fl_login_method m; const char *label; } method_tab;

static int visible_methods(const fl_login *l, method_tab *out) {
    int n = 0;
    for (int m = 0; m < FL_METHOD_COUNT; m++) {
        if (!l->method_enabled[m]) continue;
        out[n].m = (fl_login_method)m;
        if (m == FL_METHOD_PASSWORD && l->login_name) out[n].label = l->login_name;
        else if (m == FL_METHOD_LDAP && l->ldap_name) out[n].label = l->ldap_name;
        else out[n].label = fl_login_method_name((fl_login_method)m);
        n++;
    }
    return n;
}

static const char *account_type_of(fl_ui_state *s) {
    const fl_login *l = &s->login;
    if (l->account_type_count <= 0) return "email";   /* primary path: e-mail + password */
    if (s->account_type_idx >= l->account_type_count) s->account_type_idx = 0;
    return l->account_types[s->account_type_idx];
}

/* default the account-type picker to e-mail when the tenant offers it */
static void prefer_email(fl_ui_state *s) {
    const fl_login *l = &s->login;
    for (int i = 0; i < l->account_type_count; i++)
        if (!strcmp(l->account_types[i], "email")) { s->account_type_idx = i; return; }
}

static void screen_choose(cui_ctx *ui, fl_ui_state *s) {
    fl_login *l = &s->login;
    method_tab tabs[FL_METHOD_COUNT];
    const char *labels[FL_METHOD_COUNT];
    int n = visible_methods(l, tabs);
    for (int i = 0; i < n; i++) labels[i] = tabs[i].label;
    if (s->method_tab >= n) s->method_tab = 0;

    cui_heading(ui, "Sign in", 2);
    if (n > 1) cui_segmented(ui, "methods", labels, n, &s->method_tab, .full_width = true);
    fl_login_method m = n ? tabs[s->method_tab].m : FL_METHOD_PASSWORD;

    if (m == FL_METHOD_QR) {
        cui_secondary(ui, "Scan a QR code with the FeiLian app on your phone.");
        if (cui_button(ui, "Show QR code", .variant = CUI_BUTTON_PRIMARY)) submit(s, FL_JOB_QR_START);
        return;
    }
    if (m == FL_METHOD_SSO) {
        cui_secondary(ui, "Sign in with your identity provider in a browser.");
        if (l->sso_alias_count > 1) {
            if (s->sso_idx >= l->sso_alias_count) s->sso_idx = 0;
            cui_segmented(ui, "sso_alias", (const char *const *)l->sso_aliases, l->sso_alias_count,
                          &s->sso_idx, .full_width = true);
        } else if (l->sso_alias_count == 1) {
            cui_textf(ui, "Provider: %s", l->sso_aliases[0]);
        }
        if (cui_button(ui, "Continue with SSO", .variant = CUI_BUTTON_PRIMARY)) {
            const char *alias = l->sso_alias_count ? l->sso_aliases[s->sso_idx < l->sso_alias_count ? s->sso_idx : 0]
                                                   : "";
            fl_strlcpy(s->job_a, alias, sizeof s->job_a);
            submit(s, FL_JOB_SSO_START);
        }
        return;
    }
    cui_secondary(ui, "Enter your e-mail and password.");

    if ((m == FL_METHOD_PASSWORD || m == FL_METHOD_OTP) && l->account_type_count > 1)
        cui_select(ui, "acctype", (const char *const *)l->account_types, l->account_type_count,
                   &s->account_type_idx, .label = "Account type");

    const char *acc_label = m == FL_METHOD_SMS ? "Mobile number" : m == FL_METHOD_EMAIL ? "E-mail" : "Account";
    if ((m == FL_METHOD_PASSWORD || m == FL_METHOD_OTP) && !strcmp(account_type_of(s), "email")) acc_label = "E-mail";
    int fa = cui_input(ui, "account", s->in_account, sizeof s->in_account, .label = acc_label, .autofocus = true);
    (void)fa;

    if (m == FL_METHOD_SMS || m == FL_METHOD_EMAIL) {
        if (cui_button(ui, "Send code", .variant = CUI_BUTTON_PRIMARY, .disabled = !s->in_account[0])) {
            fl_strlcpy(s->job_a, s->in_account, sizeof s->job_a);
            s->job_method = (int)m;
            submit(s, FL_JOB_CODE_SEND);
        }
        return;
    }

    int is_otp = m == FL_METHOD_OTP;
    int fs = cui_input(ui, "secret", s->in_secret, sizeof s->in_secret,
                       .label = is_otp ? "Authenticator code" : "Password", .password = !is_otp);
    bool go = cui_button(ui, "Sign in", .variant = CUI_BUTTON_PRIMARY,
                         .disabled = !s->in_account[0] || !s->in_secret[0]);
    if ((go || (fs & CUI_SUBMITTED)) && s->in_account[0] && s->in_secret[0]) {
        fl_strlcpy(s->job_a, s->in_account, sizeof s->job_a);
        fl_strlcpy(s->job_b, s->in_secret, sizeof s->job_b);
        fl_strlcpy(s->job_c, account_type_of(s), sizeof s->job_c);
        s->job_method = (int)m;
        wipe_inputs(s);
        submit(s, is_otp ? FL_JOB_TOTP : FL_JOB_PASSWORD);
    }
}

static void screen_code_sent(cui_ctx *ui, fl_ui_state *s) {
    cui_heading(ui, "Enter the code", 2);
    cui_secondary(ui, s->login.account ? s->login.account : "");
    int f = cui_input(ui, "code", s->in_code, sizeof s->in_code, .label = "Verification code", .autofocus = true);
    cui_row(ui, .gap = 8) {
        if (cui_button(ui, "Back")) fl_login_back(&s->login);
        bool go = cui_button(ui, "Verify", .variant = CUI_BUTTON_PRIMARY, .disabled = !s->in_code[0]);
        if ((go || (f & CUI_SUBMITTED)) && s->in_code[0]) {
            fl_strlcpy(s->job_b, s->in_code, sizeof s->job_b);
            wipe_inputs(s);
            submit(s, FL_JOB_CODE_VERIFY);
        }
    }
}

static void screen_mfa(cui_ctx *ui, fl_ui_state *s) {
    fl_login *l = &s->login;
    cui_heading(ui, "Second factor", 2);
    if (l->mfa_count <= 0) {
        cui_alert(ui, "The server asked for a second factor but listed none.", .tone = CUI_TONE_DANGER);
        if (cui_button(ui, "Back")) fl_login_back(l);
        return;
    }
    if (s->mfa_idx >= l->mfa_count) s->mfa_idx = 0;
    if (l->mfa_count > 1) {
        int before = s->mfa_idx;
        cui_segmented(ui, "mfa", (const char *const *)l->mfa_types, l->mfa_count, &s->mfa_idx, .full_width = true);
        if (before != s->mfa_idx) l->mfa_sent = 0;
    }
    const char *t = l->mfa_types[s->mfa_idx];
    int sendable = !strcmp(t, "mobile") || !strcmp(t, "email");
    if (!strcmp(t, "passkey")) {
        cui_empty_state(ui, "Passkey", .description = "Passkeys are not available on this platform. Pick another factor.");
        return;
    }
    if (!strcmp(t, "mobile") && l->mfa_mobile) cui_textf(ui, "Code goes to %s", l->mfa_mobile);
    if (!strcmp(t, "email") && l->mfa_email) cui_textf(ui, "Code goes to %s", l->mfa_email);
    if (sendable && cui_button(ui, l->mfa_sent ? "Send again" : "Send code")) {
        fl_strlcpy(s->job_a, t, sizeof s->job_a);
        submit(s, FL_JOB_MFA_SEND);
        return;
    }
    int is_pw = !strcmp(t, "password");
    int f;
    if (is_pw)
        f = cui_input(ui, "mfa_pw", s->in_secret, sizeof s->in_secret, .label = "Password", .password = true);
    else
        f = cui_input(ui, "mfa_code", s->in_code, sizeof s->in_code,
                      .label = !strcmp(t, "otp") ? "Authenticator code" : "Verification code", .autofocus = true);
    const char *val = is_pw ? s->in_secret : s->in_code;
    cui_row(ui, .gap = 8) {
        if (cui_button(ui, "Back")) { wipe_inputs(s); fl_login_back(l); }
        bool go = cui_button(ui, "Verify", .variant = CUI_BUTTON_PRIMARY, .disabled = !val[0]);
        if ((go || (f & CUI_SUBMITTED)) && val[0]) {
            fl_strlcpy(s->job_a, t, sizeof s->job_a);
            fl_strlcpy(s->job_b, val, sizeof s->job_b);
            wipe_inputs(s);
            submit(s, FL_JOB_MFA_VERIFY);
        }
    }
}

static void screen_change_password(cui_ctx *ui, fl_ui_state *s) {
    fl_login *l = &s->login;
    cui_heading(ui, l->is_forget ? "Reset your password" : "Set a new password", 2);
    if (l->password_rule) cui_secondary(ui, l->password_rule);
    cui_input(ui, "newpw", s->in_secret, sizeof s->in_secret, .label = "New password", .password = true);
    int f = cui_input(ui, "newpw2", s->in_secret2, sizeof s->in_secret2, .label = "Confirm", .password = true);
    int match = s->in_secret[0] && !strcmp(s->in_secret, s->in_secret2);
    if (s->in_secret2[0] && !match) cui_text(ui, "Passwords do not match", .color = CUI_COLOR_DANGER);
    cui_row(ui, .gap = 8) {
        if (l->can_skip && cui_button(ui, "Skip")) { wipe_inputs(s); submit(s, FL_JOB_SKIP_PW); }
        bool go = cui_button(ui, "Change password", .variant = CUI_BUTTON_PRIMARY, .disabled = !match);
        if ((go || (f & CUI_SUBMITTED)) && match) {
            fl_strlcpy(s->job_b, s->in_secret, sizeof s->job_b);
            wipe_inputs(s);
            submit(s, FL_JOB_CHANGE_PW);
        }
    }
}

static void screen_radius(cui_ctx *ui, fl_ui_state *s) {
    cui_heading(ui, "RADIUS challenge", 2);
    cui_secondary(ui, "Your RADIUS server asked for an additional response.");
    int f = cui_input(ui, "radius", s->in_code, sizeof s->in_code, .label = "Response", .autofocus = true);
    cui_row(ui, .gap = 8) {
        if (cui_button(ui, "Back")) fl_login_back(&s->login);
        bool go = cui_button(ui, "Submit", .variant = CUI_BUTTON_PRIMARY, .disabled = !s->in_code[0]);
        if ((go || (f & CUI_SUBMITTED)) && s->in_code[0]) {
            fl_strlcpy(s->job_b, s->in_code, sizeof s->job_b);
            wipe_inputs(s);
            submit(s, FL_JOB_RADIUS);
        }
    }
}

static void screen_select_user(cui_ctx *ui, fl_ui_state *s) {
    fl_login *l = &s->login;
    cui_heading(ui, "Choose an account", 2);
    for (int i = 0; i < l->user_count; i++) {
        cui_id_scope(ui, l->users[i].uid) {
            if (cui_list_item(ui, l->users[i].name, .subtitle = l->users[i].detail, .avatar = l->users[i].name)) {
                s->job_index = i;
                submit(s, FL_JOB_SELECT);
            }
        }
    }
    if (cui_button(ui, "Back")) fl_login_back(l);
}

static void screen_webview(cui_ctx *ui, fl_ui_state *s) {
    cui_heading(ui, "Action required in a browser", 2);
    cui_secondary(ui, "Open this page in a browser, complete it, then sign in again:");
    if (s->login.link) {
        cui_text(ui, s->login.link);
        cui_copy_button(ui, "copylink", s->login.link);
    }
    if (cui_button(ui, "Back to sign in")) fl_login_back(&s->login);
}

/* graphical QR code for the login link (encoded once per link, cached) */
typedef struct { const fl_qr *qr; } qr_paint_user;

static void qr_paint(cui_ctx *ui, cui_rect rect, void *user) {
    const fl_qr *qr = ((const qr_paint_user *)user)->qr;
    cui_draw_rect(ui, rect, CUI_CORNERS(0), CUI_RGB(0xffffff));
    float cell = rect.w / (float)(qr->size + 8);   /* 4-module quiet zone */
    for (int y = 0; y < qr->size; y++) {
        int x = 0;
        while (x < qr->size) {
            if (!fl_qr_module(qr, x, y)) { x++; continue; }
            int x0 = x;
            while (x < qr->size && fl_qr_module(qr, x, y)) x++;
            cui_rect r = { rect.x + (x0 + 4) * cell, rect.y + (y + 4) * cell,
                           (x - x0) * cell, cell };
            cui_draw_rect(ui, r, CUI_CORNERS(0), CUI_RGB(0x000000));
        }
    }
}

static void draw_qr(cui_ctx *ui, const char *link) {
    static char cached_link[1024];
    static fl_qr cached_qr;
    static int cached_ok;
    if (strcmp(cached_link, link)) {
        fl_strlcpy(cached_link, link, sizeof cached_link);
        cached_ok = fl_qr_encode(link, &cached_qr) == 0;
    }
    if (!cached_ok) return;   /* too long to encode: link text still shown */
    qr_paint_user u = { &cached_qr };
    cui_canvas(ui, "qrcode", CUI_PX(252), CUI_PX(252), qr_paint, &u, sizeof u);
}

static void screen_qr(cui_ctx *ui, fl_ui_state *s) {
    cui_heading(ui, "QR-code login", 2);
    cui_secondary(ui, "Scan this code with the FeiLian app, then confirm on your phone. "
                      "A fresh code is fetched automatically when this one expires.");
    const char *link = s->login.qr_url ? s->login.qr_url : s->poll_link;
    if (link && *link) {
        draw_qr(ui, link);
        cui_text(ui, link);
        cui_copy_button(ui, "copyqr", link);
    }
    cui_row(ui, .gap = 8) {
        if (cui_button(ui, "Back")) { fl_login_back(&s->login); refresh_labels(s); }
        if (cui_button(ui, "New code")) submit(s, FL_JOB_QR_REFRESH);
        if (cui_button(ui, "Check now", .variant = CUI_BUTTON_PRIMARY,
                       .disabled = !s->login.poll_active))
            submit(s, FL_JOB_QR_POLL);
    }
}

static void screen_sso(cui_ctx *ui, fl_ui_state *s) {
    cui_heading(ui, "Single sign-on", 2);
    cui_secondary(ui, "Open this link in your browser and sign in there. This window "
                      "checks automatically; if the browser hands back a corplink:// "
                      "callback URL, paste it below.");
    if (s->login.sso_alias) cui_textf(ui, "Provider: %s", s->login.sso_alias);
    const char *link = s->login.sso_url ? s->login.sso_url : s->poll_link;
    if (link && *link) {
        cui_text(ui, link);
        cui_copy_button(ui, "copysso", link);
    }
    int f = cui_input(ui, "callback", s->in_callback, sizeof s->in_callback,
                      .label = "Callback URL (optional)", .placeholder = "corplink://login/callback?…");
    cui_row(ui, .gap = 8) {
        if (cui_button(ui, "Back")) {
            fl_secure_zero(s->in_callback, sizeof s->in_callback);
            fl_login_back(&s->login);
            refresh_labels(s);
        }
        bool go = cui_button(ui, "Submit callback", .disabled = !s->in_callback[0]);
        if ((go || (f & CUI_SUBMITTED)) && s->in_callback[0]) {
            fl_strlcpy(s->job_a, s->in_callback, sizeof s->job_a);
            fl_secure_zero(s->in_callback, sizeof s->in_callback);
            submit(s, FL_JOB_SSO_CALLBACK);
        }
        if (cui_button(ui, "Check now", .variant = CUI_BUTTON_PRIMARY,
                       .disabled = !s->login.poll_active))
            submit(s, FL_JOB_SSO_POLL);
    }
}

static void screen_error(cui_ctx *ui, fl_ui_state *s) {
    cui_heading(ui, "Cannot continue", 2);
    if (cui_button(ui, "Back to sign in", .variant = CUI_BUTTON_PRIMARY)) fl_login_back(&s->login);
}

static const char *proto_name(int p) { return p == 1 ? "TCP" : p == 2 ? "Auto" : "UDP"; }
static const char *mode_name(int m) { return m == 1 ? "Split" : m == 2 ? "Full" : "Any"; }

static void screen_gateways(cui_ctx *ui, fl_ui_state *s) {
    cui_row(ui, .gap = 8, .width = CUI_FILL) {
        cui_heading(ui, "Gateways", 2);
        cui_spacer(ui);
        if (cui_button(ui, "Refresh", .icon = CUI_ICON_REFRESH_CW)) submit(s, FL_JOB_VPN_LIST);
        if (cui_button(ui, "Sign out", .icon = CUI_ICON_LOG_OUT, .variant = CUI_BUTTON_OUTLINE)) submit(s, FL_JOB_LOGOUT);
    }
    if (s->cfg.last_account) cui_textf(ui, "Signed in as %s", s->cfg.last_account);
    if (!s->vpn_loaded) { cui_spinner(ui, 20); return; }
    if (s->vpn.count == 0) {
        cui_empty_state(ui, "No gateways", .description = "The tenant returned no VPN gateways for this account.");
        return;
    }
    static const cui_table_column cols[] = {
        { "Name", CUI_GROW(3) }, { "Address", CUI_GROW(2) }, { "Ports (vpn/api)", CUI_GROW(2) },
        { "Protocol", CUI_GROW(1) }, { "Mode", CUI_GROW(1) },
    };
    if (s->vpn_selected >= s->vpn.count) s->vpn_selected = 0;
    cui_table(ui, "gw", cols, 5, .striped = true, .selectable = true, .height = CUI_PX(280)) {
        for (int i = 0; i < s->vpn.count; i++) {
            const fl_vpn_node *n = &s->vpn.nodes[i];
            if (cui_table_row(ui, i == s->vpn_selected)) s->vpn_selected = i;
            cui_table_cell_textf(ui, "%s%s", n->display_name ? n->display_name : (n->name ? n->name : "?"),
                                 n->exclude ? " (excluded)" : "");
            cui_table_cell_text(ui, n->ip ? n->ip : "");
            cui_table_cell_textf(ui, "%d / %d", n->vpn_port, n->api_port);
            cui_table_cell_text(ui, proto_name(n->protocol_mode));
            cui_table_cell_text(ui, mode_name(n->mode));
        }
    }
    fl_vpn_status vs;
    fl_vpn_status_get(&s->tunnel, &vs);
    int up = vs.state == FL_VPN_CONNECTED || vs.state == FL_VPN_CONNECTING || vs.state == FL_VPN_DISCONNECTING;
    if (!up) {
        static const char *const MODES[] = { "Split tunnel", "Full tunnel" };
        static const char *const PROTOS[] = { "Gateway default", "UDP", "TCP", "Auto" };
        static const char *const VMODES[] = { "VPN mode (TUN)", "Proxy mode (SOCKS5/HTTP)" };
        cui_segmented(ui, "vmode", VMODES, 2, &s->vmode_idx, .full_width = true);
        cui_row(ui, .gap = 8, .width = CUI_FILL) {
            cui_segmented(ui, "mode", MODES, 2, &s->mode_idx);
            cui_select(ui, "proto", PROTOS, 4, &s->proto_idx);
        }
        if (s->vmode_idx == 1)
            cui_input(ui, "pport", s->in_proxy_port, sizeof s->in_proxy_port, .label = "Local proxy port",
                      .placeholder = "1080");
        cui_input(ui, "upstream", s->in_upstream, sizeof s->in_upstream,
                  .label = "Upstream proxy (optional, for chaining)", .placeholder = "socks5://127.0.0.1:10808");
        if (vs.last_code == FL_CODE_VPN_NEEDS_MFA)
            cui_input(ui, "otp", s->in_otp, sizeof s->in_otp, .label = "One-time code for the gateway",
                      .placeholder = "123456");
        const fl_vpn_node *sel = &s->vpn.nodes[s->vpn_selected];
        cui_row(ui, .gap = 8) {
            if (cui_button(ui, "Connect", .variant = CUI_BUTTON_PRIMARY, .icon = CUI_ICON_SHIELD,
                           .disabled = sel->exclude))
                fl_ui_connect_selected(s);
            if (s->vmode_idx == 1) cui_secondary(ui, "No root needed: apps use the local SOCKS5/HTTP proxy.");
            else cui_secondary(ui, "Needs root or CAP_NET_ADMIN (TUN, routes) and CAP_NET_BIND_SERVICE (DNS on :53).");
        }
    }
}

/* ------------------------------------------------------------ tunnel panel */

int fl_ui_connect_selected(fl_ui_state *s) {
    if (!s->tunnel_ok || s->vpn_selected < 0 || s->vpn_selected >= s->vpn.count) return -1;
    if (s->worker_ok && fl_worker_busy(&s->worker)) return -1;
    s->conn_index = s->vpn_selected;
    /* F3 settings from the screen -> config (saved) */
    s->cfg.vpn_mode = s->vmode_idx == 1 ? FL_MODE_PROXY : FL_MODE_TUN;
    int port = atoi(s->in_proxy_port);
    if (port > 0 && port <= 65535) s->cfg.proxy_port = port;
    snprintf(s->in_proxy_port, sizeof s->in_proxy_port, "%d", s->cfg.proxy_port);
    char *u = fl_strdup(s->in_upstream);
    if (u) fl_trim_inplace(u);
    fl_set_str(&s->cfg.upstream_proxy, (u && *u) ? u : NULL);
    if (u) { fl_secure_zero(u, strlen(u)); free(u); }
    if (s->cfg.path) {
        char err[128];
        fl_config_save(&s->cfg, err, sizeof err);
    }
    fl_strlcpy(s->job_b, s->in_otp, sizeof s->job_b);
    return submit(s, FL_JOB_VPN_CONNECT);
}

int fl_ui_disconnect(fl_ui_state *s) {
    if (!s->tunnel_ok || (s->worker_ok && fl_worker_busy(&s->worker))) return -1;
    return submit(s, FL_JOB_VPN_DISCONNECT);
}

void fl_ui_tunnel_summary(const fl_vpn_status *st, char *out, size_t cap) {
    char up[32], down[32];
    fl_fmt_bytes(st->wg.tx_bytes, up, sizeof up);
    fl_fmt_bytes(st->wg.rx_bytes, down, sizeof down);
    switch (st->state) {
    case FL_VPN_CONNECTED:
        if (st->mode == FL_MODE_PROXY)
            snprintf(out, cap, "Connected to %s  ·  %s/%d  ·  %s  ·  proxy %s:%d  ·  up %s / down %s", st->node,
                     st->ip, st->prefix, st->proto, st->proxy_listen, st->proxy_port, up, down);
        else
            snprintf(out, cap, "Connected to %s  ·  %s/%d  ·  %s  ·  up %s / down %s", st->node, st->ip, st->prefix,
                     st->proto, up, down);
        break;
    case FL_VPN_CONNECTING: snprintf(out, cap, "Connecting to %s…", st->node); break;
    case FL_VPN_DISCONNECTING: snprintf(out, cap, "Disconnecting…"); break;
    case FL_VPN_ERROR: snprintf(out, cap, "VPN error: %s", st->error); break;
    case FL_VPN_DISCONNECTED: snprintf(out, cap, "Not connected"); break;
    }
}

static void tunnel_panel(cui_ctx *ui, fl_ui_state *s, int busy) {
    fl_vpn_status st;
    fl_vpn_status_get(&s->tunnel, &st);
    if (st.state == FL_VPN_DISCONNECTED && !st.error[0]) return;
    cui_card(ui, .width = CUI_FILL, .pad = 14, .gap = 8) {
        cui_row(ui, .gap = 8, .width = CUI_FILL) {
            cui_heading(ui, "VPN", 3);
            cui_tone tone = st.state == FL_VPN_CONNECTED ? CUI_TONE_SUCCESS
                          : st.state == FL_VPN_ERROR ? CUI_TONE_DANGER : CUI_TONE_INFO;
            cui_badge(ui, fl_vpn_state_str(st.state), .tone = tone, .dot = true);
            if (st.state == FL_VPN_CONNECTING || st.state == FL_VPN_DISCONNECTING) cui_spinner(ui, 16);
            cui_spacer(ui);
            if (st.state == FL_VPN_CONNECTED &&
                cui_button(ui, "Disconnect", .icon = CUI_ICON_LOG_OUT, .variant = CUI_BUTTON_OUTLINE, .disabled = busy))
                fl_ui_disconnect(s);
        }
        if (st.node[0]) cui_textf(ui, "Gateway: %s", st.node);
        if (st.state == FL_VPN_CONNECTED) {
            char up[32], down[32];
            fl_fmt_bytes(st.wg.tx_bytes, up, sizeof up);
            fl_fmt_bytes(st.wg.rx_bytes, down, sizeof down);
            cui_textf(ui, "Address %s/%d%s%s  ·  MTU %d  ·  %s  ·  %s", st.ip, st.prefix, st.ipv6[0] ? "  " : "",
                      st.ipv6, st.mtu, st.proto, st.full ? "Full tunnel" : "Split tunnel");
            if (st.mode == FL_MODE_PROXY)
                cui_textf(ui, "Proxy mode: SOCKS5/HTTP on %s:%d  ·  %d open  ·  %llu via tunnel / %llu direct",
                          st.proxy_listen, st.proxy_port, st.proxy.active,
                          (unsigned long long)st.proxy.conns_tunnel, (unsigned long long)st.proxy.conns_direct);
            else cui_secondary(ui, "VPN mode: system routes and DNS point at the tunnel");
            if (strcmp(st.upstream, "direct"))
                cui_textf(ui, "Via upstream proxy %s%s", st.upstream, st.forced_tcp ? " (UDP replaced by TCP)" : "");
            cui_textf(ui, "Sent %s (%llu packets)  ·  Received %s (%llu packets)", up,
                      (unsigned long long)st.wg.tx_packets, down, (unsigned long long)st.wg.rx_packets);
            long long age = st.wg.last_handshake_unix ? (long long)time(NULL) - st.wg.last_handshake_unix : -1;
            if (age < 0) cui_secondary(ui, "no handshake yet");
            else cui_textf(ui, "Last handshake %llds ago  ·  status reports %d ok / %d failed", age,
                                    st.reports_ok, st.reports_failed);
            if (st.wg.error[0]) cui_secondary(ui, st.wg.error);
        }
        if (st.state == FL_VPN_ERROR) cui_alert(ui, st.error, .tone = CUI_TONE_DANGER);
    }
}

/* ------------------------------------------------------------ frame */

void fl_ui_frame(cui_ctx *ui, fl_ui_state *s) {
    if (s->worker_ok && fl_worker_take_done(&s->worker)) after_job(s);
    int busy = s->worker_ok && fl_worker_busy(&s->worker);
    /* QR/SSO waiting: one short poll job every 2 s / 1 s; between polls
     * the link screen below stays drawn and interactive */
    if (!busy && s->worker_ok && s->login.poll_active &&
        (s->login.step == FL_STEP_QR || s->login.step == FL_STEP_SSO) &&
        (long long)time(NULL) >= s->poll_next) {
        if (submit(s, s->login.step == FL_STEP_QR ? FL_JOB_QR_POLL : FL_JOB_SSO_POLL) == 0)
            busy = 1;
    }
    if (busy) cui_request_wakeup(ui, 0.1f);   /* poll the worker; the loop otherwise sleeps */
    else if (s->login.poll_active &&
             (s->login.step == FL_STEP_QR || s->login.step == FL_STEP_SSO))
        cui_request_wakeup(ui, 0.5f);         /* wake to fire the next poll */
    else if (s->tunnel_ok) {
        fl_vpn_status vs;
        fl_vpn_status_get(&s->tunnel, &vs);
        if (vs.state == FL_VPN_CONNECTED) cui_request_wakeup(ui, 1.0f);   /* live byte counters */
    }
    int vpn_job_running = busy && (s->job == FL_JOB_VPN_CONNECT || s->job == FL_JOB_VPN_DISCONNECT);

    cui_scroll(ui, .id = "page") {
        cui_column(ui, .pad = 28, .gap = 14, .width = CUI_FILL, .max_width = 720) {
            cui_row(ui, .gap = 10, .width = CUI_FILL) {
                cui_heading(ui, "CorpLink", 1);
                char rep[40];
                snprintf(rep, sizeof rep, "reports as %s", OS_LABELS[fl_config_os(&s->cfg)]);
                cui_badge(ui, rep, .tone = CUI_TONE_INFO, .dot = true);
            }
            if (s->tenant_label[0]) cui_secondary(ui, s->tenant_label);
            cui_separator(ui);

            if (s->tunnel_ok) tunnel_panel(ui, s, busy);
            if (!s->worker_ok) {
                cui_alert(ui, "Could not start the background worker thread.", .tone = CUI_TONE_DANGER);
            } else if (vpn_job_running) {
                /* the tunnel panel above shows the progress */
            } else if (busy) {
                /* the worker owns the core state: draw nothing that reads it
                 * (poll_link/status are UI-owned copies) */
                cui_row(ui, .gap = 10) {
                    cui_spinner(ui, 18);
                    cui_label(ui, s->status[0] ? s->status : "Working…");
                }
                if (s->poll_link[0] &&
                    (s->job == FL_JOB_QR_START || s->job == FL_JOB_QR_POLL ||
                     s->job == FL_JOB_QR_REFRESH || s->job == FL_JOB_SSO_START ||
                     s->job == FL_JOB_SSO_POLL || s->job == FL_JOB_SSO_CALLBACK)) {
                    if (s->job == FL_JOB_QR_START || s->job == FL_JOB_QR_POLL ||
                        s->job == FL_JOB_QR_REFRESH)
                        draw_qr(ui, s->poll_link);   /* stay scannable while polling */
                    cui_text(ui, s->poll_link);
                    cui_copy_button(ui, "copypoll", s->poll_link);
                }
            } else {
                status_line(ui, s);
                switch (s->login.step) {
                case FL_STEP_NEED_COMPANY:    screen_company(ui, s); break;
                case FL_STEP_CHOOSE:          screen_choose(ui, s); break;
                case FL_STEP_CODE_SENT:       screen_code_sent(ui, s); break;
                case FL_STEP_MFA:             screen_mfa(ui, s); break;
                case FL_STEP_CHANGE_PASSWORD: screen_change_password(ui, s); break;
                case FL_STEP_RADIUS_CHALLENGE: screen_radius(ui, s); break;
                case FL_STEP_SELECT_USER:     screen_select_user(ui, s); break;
                case FL_STEP_WEBVIEW:         screen_webview(ui, s); break;
                case FL_STEP_ERROR:           screen_error(ui, s); break;
                case FL_STEP_QR:              screen_qr(ui, s); break;
                case FL_STEP_SSO:             screen_sso(ui, s); break;
                case FL_STEP_DONE:            screen_gateways(ui, s); break;
                }
                if (s->login.step == FL_STEP_CHOOSE) os_selector(ui, s);
                if (s->login.step != FL_STEP_NEED_COMPANY && s->login.step != FL_STEP_DONE &&
                    s->login.step != FL_STEP_QR && s->login.step != FL_STEP_SSO) {
                    if (cui_link(ui, "Use a different company")) s->login.step = FL_STEP_NEED_COMPANY;
                }
            }
        }
    }
}
