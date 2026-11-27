/* fl_ui.c - CUI screens. See fl_ui.h. */
#include "fl_ui.h"
#include "fl_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------ worker jobs */

static void run_job(void *p) {
    fl_ui_state *s = p;
    fl_login *l = &s->login;
    int rc = FL_OK;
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
    case FL_JOB_NONE: break;
    }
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
}

static int submit(fl_ui_state *s, fl_job_kind k) {
    if (!s->worker_ok) return -1;
    s->job = k;
    if (fl_worker_submit(&s->worker, run_job, s)) return -1;
    fl_strlcpy(s->status, "Working…", sizeof s->status);
    return 0;
}

static void after_job(fl_ui_state *s) {
    fl_job_kind k = s->job;
    s->job = FL_JOB_NONE;
    if (s->login.step == FL_STEP_DONE && (k != FL_JOB_VPN_LIST && k != FL_JOB_LOGOUT)) {
        /* just signed in (or session resumed): load gateways */
        refresh_labels(s);
        s->vpn_loaded = 0;
        submit(s, FL_JOB_VPN_LIST);
        return;
    }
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
    s->worker_ok = fl_worker_start(&s->worker) == 0;
    if (s->cfg.company.code) fl_strlcpy(s->in_company, s->cfg.company.code, sizeof s->in_company);
    if (s->cfg.last_account) fl_strlcpy(s->in_account, s->cfg.last_account, sizeof s->in_account);
    refresh_labels(s);
    if (s->cfg.company.domain) submit(s, FL_JOB_START);
    return 0;
}

void fl_ui_shutdown(fl_ui_state *s) {
    fl_worker_stop(&s->worker);
    fl_vpn_list_free(&s->vpn);
    fl_login_free(&s->login);
    fl_client_free(&s->client);
    fl_secure_zero(s->in_secret, sizeof s->in_secret);
    fl_secure_zero(s->in_secret2, sizeof s->in_secret2);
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

static void screen_company(cui_ctx *ui, fl_ui_state *s) {
    cui_heading(ui, "Enter your company code", 2);
    cui_secondary(ui, "Your administrator gives you a company code (optionally code/unit).");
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
    if (l->account_type_count <= 0) return "userid";
    if (s->account_type_idx >= l->account_type_count) s->account_type_idx = 0;
    return l->account_types[s->account_type_idx];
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

    if (m == FL_METHOD_QR || m == FL_METHOD_SSO) {
        cui_empty_state(ui, m == FL_METHOD_QR ? "QR-code login" : "Single sign-on",
                        .description = "Not implemented in this version. Choose another method.");
        return;
    }

    if ((m == FL_METHOD_PASSWORD || m == FL_METHOD_OTP) && l->account_type_count > 1)
        cui_select(ui, "acctype", (const char *const *)l->account_types, l->account_type_count,
                   &s->account_type_idx, .label = "Account type");

    const char *acc_label = m == FL_METHOD_SMS ? "Mobile number" : m == FL_METHOD_EMAIL ? "E-mail" : "Account";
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
    cui_row(ui, .gap = 8) {
        /* Phase F2: WireGuard tunnel (/vpn/conn, /vpn/report, TUN, DNS). */
        cui_button(ui, "Connect", .variant = CUI_BUTTON_PRIMARY, .icon = CUI_ICON_SHIELD, .disabled = true,
                   .tooltip = "VPN tunnel arrives in the next phase (F2)");
        cui_secondary(ui, "Connecting is not available yet.");
    }
}

/* ------------------------------------------------------------ frame */

void fl_ui_frame(cui_ctx *ui, fl_ui_state *s) {
    if (s->worker_ok && fl_worker_take_done(&s->worker)) after_job(s);
    int busy = s->worker_ok && fl_worker_busy(&s->worker);
    if (busy) cui_request_wakeup(ui, 0.1f);   /* poll the worker; the loop otherwise sleeps */

    cui_scroll(ui, .id = "page") {
        cui_column(ui, .pad = 28, .gap = 14, .width = CUI_FILL, .max_width = 720) {
            cui_row(ui, .gap = 10, .width = CUI_FILL) {
                cui_heading(ui, "CorpLink", 1);
                cui_badge(ui, "reports as Windows", .tone = CUI_TONE_INFO, .dot = true);
            }
            if (s->tenant_label[0]) cui_secondary(ui, s->tenant_label);
            cui_separator(ui);

            if (!s->worker_ok) {
                cui_alert(ui, "Could not start the background worker thread.", .tone = CUI_TONE_DANGER);
            } else if (busy) {
                /* the worker owns the core state: draw nothing that reads it */
                cui_row(ui, .gap = 10) {
                    cui_spinner(ui, 18);
                    cui_label(ui, "Working…");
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
                case FL_STEP_DONE:            screen_gateways(ui, s); break;
                }
                if (s->login.step != FL_STEP_NEED_COMPANY && s->login.step != FL_STEP_DONE) {
                    if (cui_link(ui, "Use a different company")) s->login.step = FL_STEP_NEED_COMPANY;
                }
            }
        }
    }
}
