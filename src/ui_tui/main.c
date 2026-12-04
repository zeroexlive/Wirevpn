/* corplink-tui: optional ANSI/termios terminal front-end (-DFL_BUILD_TUI=ON).
 * Same core and state machine as the CUI window. Login calls run
 * synchronously; the VPN connect runs on a background thread while a live
 * status line is shown. Ctrl-C / SIGTERM end the tunnel cleanly (routes and
 * /etc/resolv.conf restored) before exiting.
 *   corplink-tui [--config <path>] [--os windows|macos|android]
 *                [--mode tun|proxy] [--proxy-port N] [--proxy-listen IP]
 *                [--upstream socks5://host:port | http://host:port | none]
 * Options given on the command line are saved to the config.
 * A TUN-mode connect needs root or CAP_NET_ADMIN + CAP_NET_BIND_SERVICE;
 * proxy mode needs no privileges. */
#include "fl_api.h"
#include "fl_login.h"
#include "fl_qr.h"
#include "fl_spoof.h"
#include "fl_util.h"
#include "fl_vpn.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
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
static volatile sig_atomic_t g_quit;

static void on_signal(int sig) { (void)sig; g_quit = 1; }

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
    }
    fl_resp_free(&r);
    fl_vpn_list_free(&vl);
}

/* ------------------------------------------------------------ VPN */

typedef struct conn_job {
    fl_vpn *v;
    const fl_vpn_node *node;
    fl_vpn_opts opts;
    char otp[32];
    volatile int done;
    int rc;
} conn_job;

static void *conn_thread(void *p) {
    conn_job *j = p;
    j->opts.otp = j->otp[0] ? j->otp : NULL;
    j->rc = fl_vpn_connect(j->v, j->node, &j->opts);
    fl_secure_zero(j->otp, sizeof j->otp);
    j->done = 1;
    return NULL;
}

static void print_status(fl_vpn *v, int newline) {
    fl_vpn_status st;
    char line[400];
    fl_vpn_status_get(v, &st);
    switch (st.state) {
    case FL_VPN_CONNECTED: {
        char up[32], down[32];
        fl_fmt_bytes(st.wg.tx_bytes, up, sizeof up);
        fl_fmt_bytes(st.wg.rx_bytes, down, sizeof down);
        if (st.mode == FL_MODE_PROXY)
            snprintf(line, sizeof line,
                     GRN "connected" RST " %s  %s/%d  %s  proxy %s:%d (%d open)  up %s  down %s  reports %d/%d",
                     st.node, st.ip, st.prefix, st.proto, st.proxy_listen, st.proxy_port, st.proxy.active, up, down,
                     st.reports_ok, st.reports_ok + st.reports_failed);
        else
            snprintf(line, sizeof line, GRN "connected" RST " %s  %s/%d  %s  MTU %d  up %s  down %s  reports %d/%d",
                     st.node, st.ip, st.prefix, st.proto, st.mtu, up, down, st.reports_ok,
                     st.reports_ok + st.reports_failed);
        break;
    }
    case FL_VPN_CONNECTING: snprintf(line, sizeof line, "connecting to %s…", st.node); break;
    case FL_VPN_DISCONNECTING: snprintf(line, sizeof line, "disconnecting…"); break;
    case FL_VPN_ERROR: snprintf(line, sizeof line, RED "error" RST ": %s", st.error); break;
    default: snprintf(line, sizeof line, "not connected"); break;
    }
    printf("\r\033[K%s%s", line, newline ? "\n" : "");
    fflush(stdout);
}

/* returns 1 when a line was typed on stdin within ms */
static int stdin_ready(int ms) {
    struct pollfd pf = { STDIN_FILENO, POLLIN, 0 };
    return poll(&pf, 1, ms) == 1;
}

static void connect_flow(fl_vpn *v, fl_client *c) {
    fl_vpn_list vl;
    fl_resp r;
    fl_vpn_lock_client(v);
    int rc = fl_api_vpn_list(c, &vl, &r);
    fl_vpn_unlock_client(v);
    if (rc != FL_OK || vl.count == 0) {
        printf(RED "no gateways: %s (code %d)" RST "\n", r.message ? r.message : "", rc);
        fl_resp_free(&r);
        fl_vpn_list_free(&vl);
        return;
    }
    fl_resp_free(&r);
    const char *names[64];
    int n = vl.count < 64 ? vl.count : 64;
    for (int i = 0; i < n; i++) names[i] = vl.nodes[i].display_name ? vl.nodes[i].display_name : "?";
    int k = choose("Gateway", names, n);
    static const char *const VMODES[] = { "VPN mode (TUN, needs root)", "Proxy mode (local SOCKS5/HTTP, no root)" };
    int vm = k >= 0 ? choose("How to expose the tunnel", VMODES, 2) : -1;
    if (vm < 0) { fl_vpn_list_free(&vl); return; }
    c->cfg->vpn_mode = vm == 1 ? FL_MODE_PROXY : FL_MODE_TUN;
    if (vm == 1) {
        char pb[16];
        char prompt[64];
        snprintf(prompt, sizeof prompt, "Local proxy port [%d]", c->cfg->proxy_port);
        if (ask(prompt, pb, sizeof pb, 0) == 0 && pb[0]) {
            int pp = atoi(pb);
            if (pp > 0 && pp <= 65535) c->cfg->proxy_port = pp;
        }
    }
    if (c->cfg->path) { char e[128]; fl_config_save(c->cfg, e, sizeof e); }
    static const char *const MODES[] = { "Split tunnel", "Full tunnel" };
    static const char *const PROTOS[] = { "Gateway default", "UDP", "TCP", "Auto" };
    int mode = k >= 0 ? choose("Mode", MODES, 2) : -1;
    int proto = mode >= 0 ? choose("Transport", PROTOS, 4) : -1;
    if (k < 0 || mode < 0 || proto < 0) { fl_vpn_list_free(&vl); return; }
    conn_job j;
    memset(&j, 0, sizeof j);
    j.v = v;
    j.node = &vl.nodes[k];
    fl_vpn_opts_init(&j.opts);
    j.opts.full = mode == 1;
    j.opts.mode = c->cfg->vpn_mode;
    j.opts.proxy_port = c->cfg->proxy_port;
    j.opts.proxy_listen = c->cfg->proxy_listen;
    j.opts.proxy_direct = c->cfg->proxy_direct;
    j.opts.protocol = proto == 1 ? FL_WG_PROTO_UDP : proto == 2 ? FL_WG_PROTO_TCP : proto == 3 ? FL_WG_PROTO_AUTO : -1;
    for (int attempt = 0; attempt < 2; attempt++) {
        j.done = 0;
        pthread_t th;
        if (pthread_create(&th, NULL, conn_thread, &j)) break;
        while (!j.done) { print_status(v, 0); struct timespec ts = { 0, 250000000L }; nanosleep(&ts, NULL); }
        pthread_join(th, NULL);
        print_status(v, 1);
        fl_vpn_status st;
        fl_vpn_status_get(v, &st);
        if (j.rc == 0 || st.last_code != FL_CODE_VPN_NEEDS_MFA || attempt) break;
        if (ask("Gateway one-time code", j.otp, sizeof j.otp, 0)) break;
    }
    fl_vpn_list_free(&vl);
}

/* Render the QR code as Unicode half-blocks, black on white with the
 * 4-module quiet zone, so phone cameras can scan it from the terminal. */
static void print_qr(const char *link) {
    fl_qr qr;
    if (fl_qr_encode(link, &qr)) return;   /* too long: link text still shown */
    for (int y = -4; y < qr.size + 4; y += 2) {
        printf("  \033[30;47m");
        for (int x = -4; x < qr.size + 4; x++) {
            int top = fl_qr_module(&qr, x, y);
            int bot = fl_qr_module(&qr, x, y + 1);
            fputs(top && bot ? "█" : top ? "▀" : bot ? "▄" : " ", stdout);
        }
        printf(RST "\n");
    }
}

/* QR waiting loop: show the code, poll every 2 s, Enter/q cancels,
 * r fetches a fresh code. Synchronous like the rest of the TUI. */
static void qr_wait(fl_login *l) {
    char shown[1024] = "";
    while (l->step == FL_STEP_QR && !g_quit) {
        if (l->qr_url && strcmp(shown, l->qr_url)) {
            printf(BOLD "Scan with the FeiLian app:" RST "\n");
            print_qr(l->qr_url);
            printf("  %s\n", l->qr_url);
            fl_strlcpy(shown, l->qr_url, sizeof shown);
        }
        show_msg(l);
        l->message[0] = 0;
        printf(DIM "(waiting for scan; Enter/q to cancel, r for a new code)" RST "\n");
        fflush(stdout);
        if (stdin_ready(2000)) {
            char line[64];
            if (!fgets(line, sizeof line, stdin)) { g_quit = 1; return; }
            line[strcspn(line, "\r\n")] = 0;
            if (!line[0] || !strcmp(line, "q")) { fl_login_back(l); return; }
            if (!strcmp(line, "r")) { fl_login_qr_refresh(l); continue; }
        } else {
            fl_login_qr_poll(l);
        }
    }
}

/* SSO waiting loop: show the link, poll every 1 s; paste a
 * corplink:// callback URL, or Enter/q to cancel. */
static void sso_wait(fl_login *l) {
    char shown[1024] = "";
    while (l->step == FL_STEP_SSO && !g_quit) {
        if (l->sso_url && strcmp(shown, l->sso_url)) {
            printf(BOLD "Open in your browser:" RST "\n  %s\n", l->sso_url);
            fl_strlcpy(shown, l->sso_url, sizeof shown);
        }
        show_msg(l);
        l->message[0] = 0;
        printf(DIM "(waiting for browser sign-in; paste callback URL, or Enter/q to cancel)" RST "\n");
        fflush(stdout);
        if (stdin_ready(1000)) {
            char line[1024];
            if (!fgets(line, sizeof line, stdin)) { g_quit = 1; return; }
            line[strcspn(line, "\r\n")] = 0;
            if (!line[0] || !strcmp(line, "q")) { fl_login_back(l); return; }
            fl_login_sso_callback_url(l, line);
            fl_secure_zero(line, sizeof line);
        } else if (l->poll_active) {
            fl_login_sso_poll(l);
        } else {
            /* no poll token: only a pasted callback can finish this */
            char line[1024];
            if (ask("Callback URL (empty to cancel)", line, sizeof line, 0)) { g_quit = 1; return; }
            if (!line[0]) { fl_login_back(l); return; }
            fl_login_sso_callback_url(l, line);
            fl_secure_zero(line, sizeof line);
        }
    }
}

static void status_loop(fl_vpn *v) {
    printf(DIM "(live status; press Enter to return)" RST "\n");
    while (!g_quit) {
        print_status(v, 0);
        if (stdin_ready(1000)) {
            char tmp[64];
            if (!fgets(tmp, sizeof tmp, stdin)) break;
            break;
        }
    }
    printf("\n");
}

int main(int argc, char **argv) {
    const char *cfgpath = NULL, *a_os = NULL, *a_mode = NULL, *a_port = NULL, *a_listen = NULL, *a_up = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--config") && i + 1 < argc) cfgpath = argv[++i];
        else if (!strcmp(argv[i], "--os") && i + 1 < argc) a_os = argv[++i];
        else if (!strcmp(argv[i], "--mode") && i + 1 < argc) a_mode = argv[++i];
        else if (!strcmp(argv[i], "--proxy-port") && i + 1 < argc) a_port = argv[++i];
        else if (!strcmp(argv[i], "--proxy-listen") && i + 1 < argc) a_listen = argv[++i];
        else if (!strcmp(argv[i], "--upstream") && i + 1 < argc) a_up = argv[++i];
        else {
            fprintf(stderr, "usage: %s [--config <path>] [--os windows|macos|android] [--mode tun|proxy]\n"
                            "          [--proxy-port N] [--proxy-listen IP] [--upstream socks5://h:p|http://h:p|none]\n",
                    argv[0]);
            return 2;
        }
    }
    g_tty = isatty(STDIN_FILENO);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;          /* no SA_RESTART: a blocked prompt returns and we clean up */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    if (fl_http_curl_global_init()) return 1;
    fl_config cfg;
    fl_config_init(&cfg);
    char err[256] = "";
    if (fl_config_load(&cfg, cfgpath, err, sizeof err)) { fprintf(stderr, "%s\n", err); return 1; }
    int dirty = 0;
    if (a_os) {
        int known;
        fl_os_kind k = fl_spoof_os_parse(a_os, &known);
        if (!known) { fprintf(stderr, "--os: use windows, macos or android\n"); return 2; }
        fl_config_set_os(&cfg, k);
        dirty = 1;
    }
    if (a_mode) {
        if (strcmp(a_mode, "tun") && strcmp(a_mode, "proxy")) { fprintf(stderr, "--mode: tun or proxy\n"); return 2; }
        cfg.vpn_mode = !strcmp(a_mode, "proxy") ? FL_MODE_PROXY : FL_MODE_TUN;
        dirty = 1;
    }
    if (a_port) {
        int pp = atoi(a_port);
        if (pp <= 0 || pp > 65535) { fprintf(stderr, "--proxy-port: 1..65535\n"); return 2; }
        cfg.proxy_port = pp;
        dirty = 1;
    }
    if (a_listen) { fl_set_str(&cfg.proxy_listen, a_listen); dirty = 1; }
    if (a_up) { fl_set_str(&cfg.upstream_proxy, strcmp(a_up, "none") ? a_up : NULL); dirty = 1; }
    if (fl_config_ensure_device(&cfg) || dirty) fl_config_save(&cfg, err, sizeof err);
    fl_client c;
    fl_client_init(&c, &cfg, fl_http_curl_transport());
    c.autosave = 1;
    if (fl_client_load_sign_secret(&c) < 0) printf(RED "signing secret is malformed" RST "\n");
    fl_login l;
    fl_login_init(&l, &c);
    fl_vpn vpn;
    fl_vpn_init(&vpn, &c);
    printf(BOLD "CorpLink terminal client" RST DIM "  (reports as %s; %s mode%s%s)" RST "\n",
           fl_spoof_profile_get((fl_os_kind)fl_config_os(&cfg))->label, fl_vpn_mode_name(cfg.vpn_mode),
           cfg.upstream_proxy ? "; upstream proxy " : "", cfg.upstream_proxy ? "set" : "");
    if (cfg.company.domain) fl_login_start(&l);

    char a[256], b[256], t[64];
    int eula_done = 0;
    for (;;) {
        if (l.step == FL_STEP_DONE && !eula_done) {
            fl_login_eula_check(&l);   /* best effort; never blocks sign-in */
            eula_done = 1;
        }
        if (l.step != FL_STEP_DONE) eula_done = 0;
        show_msg(&l);
        l.message[0] = 0;
        switch (l.step) {
        case FL_STEP_NEED_COMPANY: {
            static const char *const OSES[] = { "Windows", "macOS", "Android" };
            char prompt[96];
            snprintf(prompt, sizeof prompt, "Report this device as 1) Windows 2) macOS 3) Android [%s]",
                     OSES[fl_config_os(&cfg)]);
            if (ask(prompt, t, sizeof t, 0)) goto out;
            if (t[0] >= '1' && t[0] <= '3') {
                fl_config_set_os(&cfg, t[0] - '1');
                fl_config_save(&cfg, err, sizeof err);
            }
            if (ask("Company code", a, sizeof a, 0)) goto out;
            fl_login_set_company(&l, a);
            break;
        }
        case FL_STEP_CHOOSE: {
            const char *names[FL_METHOD_COUNT + 1];
            fl_login_method ms[FL_METHOD_COUNT];
            int n = 0;
            for (int m = 0; m < FL_METHOD_COUNT; m++)
                if (l.method_enabled[m]) {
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
            if (m == FL_METHOD_QR) { fl_login_qr_start(&l); break; }
            if (m == FL_METHOD_SSO) {
                const char *alias = l.sso_alias_count ? l.sso_aliases[0] : NULL;
                if (l.sso_alias_count > 1) {
                    int ak = choose("SSO provider", (const char *const *)l.sso_aliases,
                                    l.sso_alias_count);
                    if (ak == -1) goto out;
                    if (ak < 0) break;
                    alias = l.sso_aliases[ak];
                }
                fl_login_sso_start(&l, alias);
                break;
            }
            /* primary path: e-mail + password */
            const char *type = "email";
            if (l.account_type_count) {
                type = l.account_types[0];
                for (int i = 0; i < l.account_type_count; i++)
                    if (!strcmp(l.account_types[i], "email")) type = "email";
            }
            int is_mail = (m == FL_METHOD_PASSWORD || m == FL_METHOD_OTP) && !strcmp(type, "email");
            if (ask(m == FL_METHOD_SMS ? "Mobile" : (m == FL_METHOD_EMAIL || is_mail) ? "E-mail" : "Account", a,
                    sizeof a, 0))
                goto out;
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
        case FL_STEP_QR:
            qr_wait(&l);
            break;
        case FL_STEP_SSO:
            sso_wait(&l);
            break;
        case FL_STEP_ERROR:
            fl_login_back(&l);
            break;
        case FL_STEP_DONE: {
            printf(GRN "Signed in" RST "%s%s\n", cfg.last_account ? " as " : "", cfg.last_account ? cfg.last_account : "");
            fl_vpn_status st;
            fl_vpn_status_get(&vpn, &st);
            if (st.state == FL_VPN_CONNECTED) {
                print_status(&vpn, 1);
                static const char *items[] = { "Live status", "Disconnect", "Sign out", "Quit" };
                int k = choose("Action", items, 4);
                if (k == -1 || k == 3) goto out;
                if (k == 0) status_loop(&vpn);
                if (k == 1) { fl_vpn_disconnect(&vpn); print_status(&vpn, 1); }
                if (k == 2) {
                    fl_vpn_disconnect(&vpn);
                    fl_login_logout(&l);
                }
            } else {
                static const char *items[] = { "Connect", "List gateways", "Sign out", "Quit" };
                int k = choose("Action", items, 4);
                if (k == -1 || k == 3) goto out;
                if (k == 0) connect_flow(&vpn, &c);
                if (k == 1) list_gateways(&c);
                if (k == 2) fl_login_logout(&l);
            }
            break;
        }
        }
        if (g_quit) goto out;
    }
out:
    if (g_quit) printf("\n");
    fl_vpn_free(&vpn);                  /* disconnects: report 101, routes and resolv.conf restored */
    /* Persist the final session state so the next launch resumes. */
    if (cfg.path && fl_config_save(&cfg, err, sizeof err))
        fprintf(stderr, "corplink-tui: session could not be saved: %s\n", err);
    fl_login_free(&l);
    fl_client_free(&c);
    fl_config_free(&cfg);
    fl_http_curl_global_cleanup();
    return 0;
}
