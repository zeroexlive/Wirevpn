/* Headless smoke test of the CUI screens: CUI software renderer, mock HTTP
 * transport, real background worker. Types the company code and credentials
 * with keyboard events, waits for the worker, and renders every login step.
 * Writes PNG snapshots when FL_UI_SNAPSHOT_DIR is set. */
#include "test.h"
#include "mock_http.h"
#include "fl_ui.h"
#include "fl_util.h"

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
    CHECK(S.vpn_loaded);
    CHECK_INT(S.vpn.count, 1);
    frames(2);
    snapshot("04_gateways");
    CHECK_INT(mock_pending(&m), 0);

    /* every other screen renders without touching the network */
    static const fl_login_step steps[] = { FL_STEP_CODE_SENT, FL_STEP_CHANGE_PASSWORD, FL_STEP_RADIUS_CHALLENGE,
                                           FL_STEP_SELECT_USER, FL_STEP_WEBVIEW, FL_STEP_ERROR };
    static const char *names[] = { "05_code", "06_change_pw", "07_radius", "08_select", "09_webview", "10_error" };
    int before = m.nreqs;
    for (size_t i = 0; i < sizeof steps / sizeof steps[0]; i++) {
        S.login.step = steps[i];
        frames(2);
        snapshot(names[i]);
    }
    CHECK_INT(m.nreqs, before);

    fl_ui_shutdown(&S);
    cui_destroy(ui);
    cui_sw_destroy(sw);
    mock_free(&m);
    unlink(cfgpath);
    rmdir(dir);
    printf("%d checks, %d failed\n", t_run, t_fail);
    return t_fail ? 1 : 0;
}
