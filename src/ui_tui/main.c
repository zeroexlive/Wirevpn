/* corplink-tui: optional ANSI/termios terminal front-end (-DFL_BUILD_TUI=ON).
 * Same core and state machine as the CUI window; calls run synchronously.
 *   corplink-tui [--config <path>] */
#include "fl_api.h"
#include "fl_login.h"
#include "fl_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#define BOLD "\033[1m"
#define DIM  "\033[2m"
#define RED  "\033[31m"
#define GRN  "\033[32m"
#define RST  "\033[0m"

static int g_tty;

static int ask(const char *prompt, char *buf, size_t cap, int secret) {
    struct termios old, raw;
    int hide = secret && g_tty && tcgetattr(STDIN_FILENO, &old) == 0;
    printf("%s: ", prompt);
    fflush(stdout);
    if (hide) {
        raw = old;
        raw.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);
    }
    char *ok = fgets(buf, (int)cap, stdin);
    if (hide) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
        printf("\n");
    }
    if (!ok) return -1;
    buf[strcspn(buf, "\r\n")] = 0;
    return 0;
}

static int choose(const char *title, const char *const *items, int n) {
    char b[16];
    printf(BOLD "%s" RST "\n", title);
    for (int i = 0; i < n; i++) printf("  %d) %s\n", i + 1, items[i]);
    if (ask("choice", b, sizeof b, 0)) return -1;
    int k = atoi(b);
    return (k >= 1 && k <= n) ? k - 1 : -2;
}

static void show_msg(const fl_login *l) {
    if (l->message[0]) printf("%s%s" RST "\n", l->last_code == FL_OK ? DIM : RED, l->message);
}

static void list_gateways(fl_client *c) {
    fl_vpn_list vl;
    fl_resp r;
    int rc = fl_api_vpn_list(c, &vl, &r);
    if (c->warn[0]) printf(RED "warning: %s" RST "\n", c->warn);
    if (rc != FL_OK) {
        printf(RED "gateway list failed: %s (code %d)" RST "\n", r.message ? r.message : "", rc);
    } else {
        printf(BOLD "%-4s %-28s %-16s %-12s %-6s %-6s" RST "\n", "id", "name", "address", "vpn/api", "proto", "mode");
        for (int i = 0; i < vl.count; i++) {
            const fl_vpn_node *n = &vl.nodes[i];
            char ports[24];
            snprintf(ports, sizeof ports, "%d/%d", n->vpn_port, n->api_port);
            printf("%-4d %-28s %-16s %-12s %-6s %-6s\n", n->id, n->display_name ? n->display_name : "?",
                   n->ip ? n->ip : "", ports, n->protocol_mode == 1 ? "TCP" : n->protocol_mode == 2 ? "Auto" : "UDP",
                   n->mode == 1 ? "Split" : n->mode == 2 ? "Full" : "Any");
        }
        printf(DIM "(connect: not available until phase F2)" RST "\n");
    }
    fl_resp_free(&r);
    fl_vpn_list_free(&vl);
}

int main(int argc, char **argv) {
    const char *cfgpath = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--config") && i + 1 < argc) cfgpath = argv[++i];
        else { fprintf(stderr, "usage: %s [--config <path>]\n", argv[0]); return 2; }
    }
    g_tty = isatty(STDIN_FILENO);
    if (fl_http_curl_global_init()) return 1;
    fl_config cfg;
    fl_config_init(&cfg);
    char err[256] = "";
    if (fl_config_load(&cfg, cfgpath, err, sizeof err)) { fprintf(stderr, "%s\n", err); return 1; }
    if (fl_config_ensure_device(&cfg)) fl_config_save(&cfg, err, sizeof err);
    fl_client c;
    fl_client_init(&c, &cfg, fl_http_curl_transport());
    c.autosave = 1;
    if (fl_client_load_sign_secret(&c) < 0) printf(RED "signing secret is malformed" RST "\n");
    fl_login l;
    fl_login_init(&l, &c);
    printf(BOLD "CorpLink terminal client" RST DIM "  (reports as Windows)" RST "\n");
    if (cfg.company.domain) fl_login_start(&l);

    char a[256], b[256], t[64];
    for (;;) {
        show_msg(&l);
        l.message[0] = 0;
        switch (l.step) {
        case FL_STEP_NEED_COMPANY:
            if (ask("Company code", a, sizeof a, 0)) goto out;
            fl_login_set_company(&l, a);
            break;
        case FL_STEP_CHOOSE: {
            const char *names[FL_METHOD_COUNT + 1];
            fl_login_method ms[FL_METHOD_COUNT];
            int n = 0;
            for (int m = 0; m < FL_METHOD_COUNT; m++)
                if (l.method_enabled[m] && m != FL_METHOD_QR && m != FL_METHOD_SSO) {
                    ms[n] = (fl_login_method)m;
                    names[n++] = fl_login_method_name((fl_login_method)m);
                }
            names[n] = "Change company";
            printf("\n" BOLD "%s" RST "\n", cfg.company.name ? cfg.company.name : cfg.company.domain);
            int k = choose("Sign in with", names, n + 1);
            if (k == -1) goto out;
            if (k < 0) break;
            if (k == n) { l.step = FL_STEP_NEED_COMPANY; break; }
            fl_login_method m = ms[k];
            const char *type = l.account_type_count ? l.account_types[0] : "userid";
            if (ask(m == FL_METHOD_SMS ? "Mobile" : m == FL_METHOD_EMAIL ? "E-mail" : "Account", a, sizeof a, 0)) goto out;
            if (m == FL_METHOD_SMS || m == FL_METHOD_EMAIL) { fl_login_code_send(&l, m, a); break; }
            if (ask(m == FL_METHOD_OTP ? "Authenticator code" : "Password", b, sizeof b, m != FL_METHOD_OTP)) goto out;
            if (m == FL_METHOD_OTP) fl_login_totp(&l, type, a, b);
            else fl_login_password(&l, m, type, a, b);
            fl_secure_zero(b, sizeof b);
            break;
        }
        case FL_STEP_CODE_SENT:
            if (ask("Code", b, sizeof b, 0)) goto out;
            fl_login_code_verify(&l, b);
            break;
        case FL_STEP_MFA: {
            if (l.mfa_count <= 0) { l.step = FL_STEP_ERROR; break; }
            int k = l.mfa_count == 1 ? 0 : choose("Second factor", (const char *const *)l.mfa_types, l.mfa_count);
            if (k == -1) goto out;
            if (k < 0) break;
            fl_strlcpy(t, l.mfa_types[k], sizeof t);
            if (!strcmp(t, "mobile") || !strcmp(t, "email")) {
                if (fl_login_mfa_send(&l, t) != FL_OK) break;
                show_msg(&l);
            }
            if (ask(!strcmp(t, "password") ? "Password" : "Code", b, sizeof b, !strcmp(t, "password"))) goto out;
            fl_login_mfa_verify(&l, t, b);
            fl_secure_zero(b, sizeof b);
            break;
        }
        case FL_STEP_CHANGE_PASSWORD:
            if (l.password_rule) printf(DIM "%s" RST "\n", l.password_rule);
            if (l.can_skip) {
                if (ask("Change password now? [Y/n]", a, sizeof a, 0)) goto out;
                if (a[0] == 'n' || a[0] == 'N') { fl_login_skip_change_password(&l); break; }
            }
            if (ask("New password", a, sizeof a, 1) || ask("Confirm", b, sizeof b, 1)) goto out;
            if (strcmp(a, b)) printf(RED "passwords do not match" RST "\n");
            else fl_login_change_password(&l, a);
            fl_secure_zero(a, sizeof a);
            fl_secure_zero(b, sizeof b);
            break;
        case FL_STEP_RADIUS_CHALLENGE:
            if (ask("RADIUS response", b, sizeof b, 0)) goto out;
            fl_login_radius_answer(&l, b);
            break;
        case FL_STEP_SELECT_USER: {
            const char *names[64];
            int n = l.user_count < 64 ? l.user_count : 64;
            for (int i = 0; i < n; i++) names[i] = l.users[i].name;
            int k = choose("Choose an account", names, n);
            if (k == -1) goto out;
            if (k >= 0) fl_login_select_user(&l, k);
            break;
        }
        case FL_STEP_WEBVIEW:
            printf("Open this page in a browser, then sign in again:\n  %s\n", l.link ? l.link : "");
            fl_login_back(&l);
            break;
        case FL_STEP_ERROR:
            fl_login_back(&l);
            break;
        case FL_STEP_DONE: {
            printf(GRN "Signed in" RST "%s%s\n", cfg.last_account ? " as " : "", cfg.last_account ? cfg.last_account : "");
            static const char *items[] = { "List gateways", "Sign out", "Quit" };
            int k = choose("Action", items, 3);
            if (k == -1 || k == 2) goto out;
            if (k == 0) list_gateways(&c);
            if (k == 1) fl_login_logout(&l);
            break;
        }
        }
    }
out:
    fl_login_free(&l);
    fl_client_free(&c);
    fl_config_free(&cfg);
    fl_http_curl_global_cleanup();
    return 0;
}
