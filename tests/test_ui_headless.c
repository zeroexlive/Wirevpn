/* Headless smoke test of the CUI screens: CUI software renderer, mock HTTP
 * transport, real background worker. Types the company code and credentials
 * with keyboard events, waits for the worker, and renders every login step.
 * Writes PNG snapshots when FL_UI_SNAPSHOT_DIR is set. */
#include "test.h"
#include "mock_http.h"
#include "fl_ui.h"
#include "fl_spoof.h"
#include "fl_util.h"
#include "fl_crypto.h"
#include "fl_wg_crypto.h"
#include "fl_wg_noise.h"
#include "fl_wg_transport.h"
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>

#include <cui/cui_render.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int t_fail, t_run;

static cui_ctx *ui;
static cui_sw_renderer *sw;
static fl_ui_state S;

static void nap(void) {
    struct timespec ts = { 0, 5 * 1000 * 1000 };
    nanosleep(&ts, NULL);
}

static void frames(int n) {
    for (int i = 0; i < n; i++) {
        cui_begin_frame(ui, 1.0f / 30.0f);
        fl_ui_frame(ui, &S);
        cui_end_frame(ui);
    }
}

/* run frames until the worker is idle and its result was taken */
static void settle(void) {
    for (int i = 0; i < 400; i++) {
        frames(1);
        if (!fl_worker_busy(&S.worker)) { frames(2); if (!fl_worker_busy(&S.worker)) return; }
        nap();
    }
    fprintf(stderr, "worker did not finish\n");
    t_fail++;
}

static void type(const char *text) { cui_input_text(ui, text); frames(1); }
static void key(cui_key k) { cui_input_key(ui, k, true, 0); frames(1); cui_input_key(ui, k, false, 0); frames(1); }

static void snapshot(const char *name) {
    const char *dir = getenv("FL_UI_SNAPSHOT_DIR");
    const cui_draw_data *dd = cui_get_draw_data(ui);
    CHECK(dd && dd->width_px > 0 && dd->command_count > 0);
    if (!dir || !dd) return;
    size_t n = (size_t)dd->width_px * (size_t)dd->height_px * 4;
    unsigned char *px = malloc(n);
    cui_sw_render(sw, dd, px, dd->width_px, dd->height_px, dd->width_px * 4, CUI_SW_RGBA);
    char path[512];
    snprintf(path, sizeof path, "%s/%s.png", dir, name);
    cui_write_png(path, px, dd->width_px, dd->height_px, dd->width_px * 4);
    free(px);
}

/* ---- in-process WireGuard gateway for the Connect test */
typedef struct gw_side { pthread_t th; volatile int stop; fl_wg_peer peer; fl_wg_transport *tr; int handshakes; } gw_side;
static void *gw_run(void *arg) {
    gw_side *g = arg;
    static uint8_t buf[70000], out[70000];
    while (!g->stop) {
        struct pollfd pf = { g->tr->pollfd(g->tr), POLLIN, 0 };
        poll(&pf, 1, 20);
        long n;
        while ((n = g->tr->recv(g->tr, buf, sizeof buf)) > 0) {
            long long now = fl_mono_ms();
            if (fl_wg_msg_type(buf, (size_t)n) == FL_WG_MSG_INITIATION) {
                uint8_t r[FL_WG_RESPONSE_LEN];
                if (!fl_wg_consume_initiation(&g->peer, now, buf, (size_t)n) && !fl_wg_create_response(&g->peer, now, r)) {
                    g->tr->send(g->tr, r, sizeof r);
                    g->handshakes++;
                }
            } else if (fl_wg_msg_type(buf, (size_t)n) == FL_WG_MSG_DATA) {
                fl_wg_decrypt(&g->peer, now, buf, (size_t)n, out, sizeof out);
            }
        }
    }
    return NULL;
}
typedef struct hook { int fd, used; } hook;
static fl_wg_transport *hook_tr(void *u, int tcp, const char *host, int port) {
    hook *h = u;
    (void)host; (void)port;
    if (tcp || h->used) return NULL;
    h->used = 1;
    return fl_wg_fd_transport(h->fd, 0);
}
static void fixed_rand(void *u, uint8_t *out, size_t n) {
    unsigned *k = u;
    char lbl[32];
    uint8_t h[32];
    snprintf(lbl, sizeof lbl, "ui-%u", (*k)++);
    fl_sha256(lbl, strlen(lbl), h);
    for (size_t i = 0; i < n; i++) out[i] = h[i % 32];
}
static int rec_cmd(void *u, const char *const *argv) { int *n = u; (*n)++; (void)argv; return 0; }

#define NEXT(a) "{\"code\":0,\"data\":{\"next\":" a "}}"

int main(void) {
    char dir[] = "/tmp/fl_ui_headless_XXXXXX";
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
    char cfgpath[300];
    snprintf(cfgpath, sizeof cfgpath, "%s/config.json", dir);

    mock_http m;
    mock_init(&m);
    mock_add(&m, FL_MATCH_URL_PRIMARY, 200,
             "{\"code\":0,\"data\":{\"name\":\"Acme\",\"domain\":\"https://vpn.acme.test\"}}", NULL);
    mock_add(&m, "/api/login/setting", 200,
             "{\"code\":0,\"data\":{\"login_orders\":[\"feilian\",\"ldap\"],\"login_verify_type\":[\"password\"]}}",
             "csrf-token=c1; Path=/");
    mock_add(&m, "/api/v1/login", 200,
             NEXT("{\"action\":\"2FA\",\"auth_list\":[\"mobile\",\"otp\"],\"mobile\":\"138****0000\"}"), NULL);
    mock_add(&m, "/api/v1/login/mfa/verify", 200, NEXT("{\"action\":\"GoToLink\",\"link\":\"Home\"}"), NULL);
    mock_add(&m, "/api/v1/config/client", 200, "{\"code\":0,\"data\":{}}", NULL);
    /* post-login EULA check (nothing unsigned) runs before the VPN list */
    mock_add(&m, "/api/v1/config/agreement", 200, "{\"code\":0,\"data\":{\"enable\":true}}", NULL);
    mock_add(&m, "/api/v2/agreement/signlist", 200, "{\"code\":0,\"data\":[]}", NULL);
    mock_add(&m, "/api/vpn/list", 200,
             "{\"code\":0,\"data\":[{\"id\":1,\"name\":\"hk\",\"display_name\":\"Hong Kong\",\"ip\":\"1.2.3.4\","
             "\"vpn_port\":8001,\"api_port\":8443,\"protocol_mode\":2,\"mode\":1}]}", NULL);

    sw = cui_sw_create();
    cui_sw_set_threads(sw, 1);
    ui = cui_create(&(cui_ctx_desc){ .renderer = cui_sw_iface(sw) });
    cui_set_viewport(ui, 820, 640, 1.0f);

    char err[256] = "";
    CHECK_INT(fl_ui_init(&S, cfgpath, mock_transport(&m), err, sizeof err), 0);
    frames(2);
    CHECK_INT(S.login.step, FL_STEP_NEED_COMPANY);
    snapshot("01_company");

    /* company code (autofocused field) + Enter -> worker -> login screen */
    type("acme");
    key(CUI_KEY_ENTER);
    settle();
    CHECK_INT(S.login.step, FL_STEP_CHOOSE);
    CHECK(S.login.method_enabled[FL_METHOD_LDAP]);
    snapshot("02_login");

    /* account (autofocused) -> Tab -> password -> Enter */
    type("alice");
    CHECK_STR(S.in_account, "alice");
    key(CUI_KEY_TAB);
    type("P@ssw0rd!");
    key(CUI_KEY_ENTER);
    settle();
    CHECK_INT(S.login.step, FL_STEP_MFA);
    CHECK(S.in_secret[0] == 0);   /* password buffer wiped after submit */
    snapshot("03_mfa");

    /* pick "otp" factor by setting the tab, type code, Enter */
    S.mfa_idx = 1;
    frames(2);
    type("123456");
    key(CUI_KEY_ENTER);
    settle();
    CHECK_INT(S.login.step, FL_STEP_DONE);
    CHECK_INT(S.login.eula_checked, 1);
    CHECK(S.vpn_loaded);
    CHECK_INT(S.vpn.count, 1);
    frames(2);
    snapshot("04_gateways");
    CHECK_INT(mock_pending(&m), 0);

    /* every other screen renders without touching the network
     * (QR/SSO poll inactive here, so no poll job fires) */
    S.login.qr_url = strdup("https://vpn.acme.test/scan?token=tok");
    S.login.sso_url = strdup("https://idp.example/auth?x=1");
    S.login.sso_alias = strdup("lark");
    static const fl_login_step steps[] = { FL_STEP_CODE_SENT, FL_STEP_CHANGE_PASSWORD, FL_STEP_RADIUS_CHALLENGE,
                                           FL_STEP_SELECT_USER, FL_STEP_WEBVIEW, FL_STEP_ERROR,
                                           FL_STEP_QR, FL_STEP_SSO };
    static const char *names[] = { "05_code", "06_change_pw", "07_radius", "08_select", "09_webview", "10_error",
                                   "11_qr", "12_sso" };
    int before = m.nreqs;
    for (size_t i = 0; i < sizeof steps / sizeof steps[0]; i++) {
        S.login.step = steps[i];
        frames(2);
        snapshot(names[i]);
    }
    CHECK_INT(m.nreqs, before);

    /* ---- Connect the selected gateway through the worker; frames keep rendering */
    S.login.step = FL_STEP_DONE;
    uint8_t gpriv[32], gpub[32], cpriv[32], cpub[32];
    fl_x25519_keygen(gpriv, gpub);
    unsigned probe = 0, rng = 0;
    fixed_rand(&probe, cpriv, 32);
    cpriv[0] &= 248; cpriv[31] = (uint8_t)((cpriv[31] & 127) | 64);
    fl_x25519_public(cpriv, cpub);
    char *gb64 = fl_base64_encode(gpub, 32);
    char conn[600];
    snprintf(conn, sizeof conn, "{\"code\":0,\"data\":{\"ip\":\"10.77.0.9\",\"ip_mask\":\"24\",\"public_key\":\"%s\","
             "\"protocol_version\":\"v2\",\"setting\":{\"vpn_mtu\":1380,\"vpn_route_split\":[\"10.0.0.0/8\"]}}}", gb64);
    free(gb64);
    mock_add(&m, "/vpn/ping", 200, "{\"code\":0}", NULL);
    mock_add(&m, "/vpn/conn", 200, conn, NULL);
    mock_add(&m, "/vpn/report", 200, "{\"code\":0}", NULL);   /* type 101 on disconnect */
    gw_side g;
    memset(&g, 0, sizeof g);
    fl_wg_peer_init(&g.peer, gpriv, cpub, NULL, FL_WG_ID_CORPLINK);
    int tun[2], wire[2];
    socketpair(AF_UNIX, SOCK_DGRAM, 0, tun);
    socketpair(AF_UNIX, SOCK_DGRAM, 0, wire);
    g.tr = fl_wg_fd_transport(wire[1], 0);
    pthread_create(&g.th, NULL, gw_run, &g);
    hook hk = { wire[0], 0 };
    int ncmd = 0;
    fl_vpn_opts to;
    fl_vpn_opts_init(&to);
    to.tun_fd = tun[0];
    to.runner.run = rec_cmd;
    to.runner.user = &ncmd;
    static const fl_gateway gwy = { "192.168.1.1", "eth0" };
    to.gateway = &gwy;
    to.no_dns = 1;
    to.skip_priv_check = 1;
    to.make_transport = hook_tr;
    to.transport_user = &hk;
    to.report_interval_ms = 600000;
    to.wg_rand = fixed_rand;
    to.wg_rand_user = &rng;
    S.test_opts = &to;
    S.vpn_selected = 0;
    frames(2);
    CHECK_INT(fl_ui_connect_selected(&S), 0);
    int drawn_while_busy = 0;
    for (int i = 0; i < 400 && fl_worker_busy(&S.worker); i++) { frames(1); drawn_while_busy++; nap(); }
    settle();
    CHECK(drawn_while_busy > 0);        /* the UI kept drawing while the worker connected */
    fl_vpn_status vs;
    fl_vpn_status_get(&S.tunnel, &vs);
    if (vs.state != FL_VPN_CONNECTED) fprintf(stderr, "connect: %s\n", vs.error);
    CHECK_INT(vs.state, FL_VPN_CONNECTED);
    CHECK_STR(vs.ip, "10.77.0.9");
    CHECK_INT(g.handshakes, 1);
    CHECK(ncmd >= 4);
    char sum[400];
    fl_ui_tunnel_summary(&vs, sum, sizeof sum);
    CHECK(strstr(sum, "Connected to Hong Kong") != NULL);
    frames(2);
    snapshot("11_connected");
    CHECK_INT(fl_ui_disconnect(&S), 0);
    settle();
    fl_vpn_status_get(&S.tunnel, &vs);
    CHECK_INT(vs.state, FL_VPN_DISCONNECTED);
    CHECK(strstr(mock_last(&m)->body, "\"type\":\"101\"") != NULL);
    frames(2);
    snapshot("12_disconnected");
    CHECK_INT(mock_pending(&m), 0);

    /* F3: proxy-mode controls and the reported-OS selector render offline */
    before = m.nreqs;
    S.vmode_idx = 1;
    fl_strlcpy(S.in_upstream, "socks5://127.0.0.1:10808", sizeof S.in_upstream);
    cui_set_viewport(ui, 820, 1100, 1.0f);
    frames(30);
    snapshot("13_proxy_mode");
    cui_set_viewport(ui, 820, 640, 1.0f);
    CHECK_INT(fl_config_set_os(&S.cfg, FL_OS_ANDROID), 1);
    S.os_idx = FL_OS_ANDROID;
    S.login.step = FL_STEP_NEED_COMPANY;
    frames(30);
    snapshot("14_company_android");
    CHECK_STR(S.cfg.device_name, "Pixel 4");
    S.login.step = FL_STEP_CHOOSE;
    cui_set_viewport(ui, 820, 800, 1.0f);
    frames(30);
    snapshot("15_login_email");
    cui_set_viewport(ui, 820, 640, 1.0f);
    CHECK_INT(m.nreqs, before);
    S.login.step = FL_STEP_DONE;

    fl_ui_shutdown(&S);
    g.stop = 1;
    pthread_join(g.th, NULL);
    fl_wg_transport_destroy(g.tr);
    close(tun[0]); close(tun[1]);
    cui_destroy(ui);
    cui_sw_destroy(sw);
    mock_free(&m);
    unlink(cfgpath);
    rmdir(dir);
    printf("%d checks, %d failed\n", t_run, t_fail);
    return t_fail ? 1 : 0;
}
