/* Login state machine + spoofing guarantees, against the mock transport. */
#include "test.h"
#include "mock_http.h"
#include "fl_login.h"
#include "fl_crypto.h"
#include "fl_spoof.h"
#include "fl_util.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

static long long fixed_clock(void *u) { (void)u; return 1700000000LL; }
static long long test_now;
static long long mutable_clock(void *u) { (void)u; return test_now; }

#define MATCH_OK "{\"code\":0,\"data\":{\"name\":\"Acme\",\"domain\":\"https://vpn.acme.test\"}}"
#define SETTING "{\"code\":0,\"data\":{\"login_orders\":[\"feilian\",\"ldap\",\"radius\",\"lark\"]," \
    "\"login_verify_type\":[\"password\",\"otp\",\"mobile\"],\"login_account\":[\"userid\",\"email\"]," \
    "\"login_name\":\"Acme ID\",\"otp_info\":{\"enable\":true,\"times\":3},\"scan_code_login_enable\":true}}"
#define NEXT(a) "{\"code\":0,\"data\":{\"next\":" a "}}"
#define DONE NEXT("{\"action\":\"GoToLink\",\"link\":\"Dashboard\"}")
#define CFG_CLIENT "{\"code\":0,\"data\":{}}"

typedef struct env { fl_config cfg; fl_client c; mock_http m; fl_login l; } env;

static void setup(env *e) {
    fl_config_init(&e->cfg);
    fl_set_str(&e->cfg.device_id, "fedcba9876543210fedcba9876543210");
    fl_set_str(&e->cfg.device_name, "DESKTOP-Q7W2E9R");
    mock_init(&e->m);
    fl_client_init(&e->c, &e->cfg, mock_transport(&e->m));
    e->c.clock = fixed_clock;
    fl_login_init(&e->l, &e->c);
}

static void teardown(env *e) {
    fl_login_free(&e->l);
    fl_client_free(&e->c);
    fl_config_free(&e->cfg);
    mock_free(&e->m);
}

static void company(env *e) {
    mock_add(&e->m, FL_MATCH_URL_PRIMARY, 200, MATCH_OK, NULL);
    mock_add(&e->m, "/api/login/setting", 200, SETTING, "csrf-token=c1; Path=/");
    CHECK_INT(fl_login_set_company(&e->l, "acme"), FL_OK);
    CHECK_INT(e->l.step, FL_STEP_CHOOSE);
}

static cJSON *last_body(env *e) {
    const mock_req *q = mock_last(&e->m);
    return q && q->body ? cJSON_Parse(q->body) : NULL;
}

/* last recorded request whose URL contains path (post-login follow-up
 * calls make fixed offsets from the end brittle) */
static const mock_req *req_for(env *e, const char *path) {
    for (int i = e->m.nreqs - 1; i >= 0; i--)
        if (e->m.reqs[i].url && strstr(e->m.reqs[i].url, path)) return &e->m.reqs[i];
    return NULL;
}

static cJSON *body_for(env *e, const char *path) {
    const mock_req *q = req_for(e, path);
    return q && q->body ? cJSON_Parse(q->body) : NULL;
}

void suite_login(void) {
    env e;

    /* --- settings parsing */
    setup(&e);
    CHECK_INT(e.l.step, FL_STEP_NEED_COMPANY);
    company(&e);
    CHECK(e.l.method_enabled[FL_METHOD_PASSWORD]);
    CHECK(e.l.method_enabled[FL_METHOD_OTP]);
    CHECK(e.l.method_enabled[FL_METHOD_SMS]);
    CHECK(!e.l.method_enabled[FL_METHOD_EMAIL]);
    CHECK(e.l.method_enabled[FL_METHOD_LDAP]);
    CHECK(e.l.method_enabled[FL_METHOD_RADIUS]);
    CHECK(e.l.method_enabled[FL_METHOD_SSO]);
    CHECK(e.l.method_enabled[FL_METHOD_QR]);
    CHECK_INT(e.l.sso_alias_count, 1);
    CHECK_STR(e.l.sso_aliases[0], "lark");
    CHECK_INT(e.l.otp_times, 3);
    CHECK_STR(e.l.login_name, "Acme ID");
    CHECK_INT(e.l.account_type_count, 2);

    /* --- password -> 2FA (sms) -> wrong code -> right code -> done */
    mock_add(&e.m, "/api/v1/login", 200,
             NEXT("{\"action\":\"2FA\",\"auth_list\":[\"mobile\",\"otp\"],\"mobile\":\"138****0000\",\"account\":\"alice\"}"), NULL);
    CHECK_INT(fl_login_password(&e.l, FL_METHOD_PASSWORD, "userid", " alice ", " P@ssw0rd! "), FL_OK);
    cJSON *b = last_body(&e);
    CHECK_STR(fl_json_str(b, "login_scene"), "feilian");
    CHECK_STR(fl_json_str(b, "account_type"), "userid");
    CHECK_STR(fl_json_str(b, "account"), "alice");
    CHECK_STR(fl_json_str(b, "password"), "f7b8016a18ada0f74f57ed999e14b971");   /* aes(trim(pw)) */
    cJSON_Delete(b);
    CHECK(strstr(mock_last(&e.m)->body, "P@ssw0rd") == NULL);
    CHECK_INT(e.l.step, FL_STEP_MFA);
    CHECK_INT(e.l.mfa_count, 2);
    CHECK_STR(e.l.mfa_types[0], "mobile");
    CHECK_STR(e.l.mfa_mobile, "138****0000");

    mock_add(&e.m, "/api/v1/login/mfa/send", 200, "{\"code\":0}", NULL);
    CHECK_INT(fl_login_mfa_send(&e.l, "mobile"), FL_OK);
    CHECK(e.l.mfa_sent);
    b = last_body(&e);
    CHECK_STR(fl_json_str(b, "mfa_type"), "mobile");
    CHECK_STR(fl_json_str(b, "account"), "alice");
    cJSON_Delete(b);

    mock_add(&e.m, "/api/v1/login/mfa/verify", 200, "{\"code\":1005,\"message\":\"wrong code\"}", NULL);
    CHECK_INT(fl_login_mfa_verify(&e.l, "mobile", "000000"), FL_CODE_WRONG_CODE);
    CHECK_INT(e.l.step, FL_STEP_MFA);
    CHECK_INT(e.l.wrong_code_count, 1);
    CHECK(strstr(e.l.message, "wrong code") != NULL);

    mock_add(&e.m, "/api/v1/login/mfa/verify", 200, DONE, "vpn-token=jwtXYZ; Path=/");
    mock_add(&e.m, "/api/v1/config/client", 200, CFG_CLIENT, NULL);
    CHECK_INT(fl_login_mfa_verify(&e.l, "mobile", " 123456 "), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    CHECK_INT(e.cfg.logged_in, 1);
    CHECK_STR(e.cfg.last_account, "alice");
    CHECK_STR(fl_jar_get(&e.cfg.jar, "vpn.acme.test", "vpn-token"), "jwtXYZ");
    CHECK_INT(mock_pending(&e.m), 0);

    /* --- logout */
    mock_add(&e.m, "/api/logout", 200, "{\"code\":0}", NULL);
    CHECK_INT(fl_login_logout(&e.l), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_CHOOSE);
    CHECK_INT(e.cfg.logged_in, 0);
    teardown(&e);

    /* --- MFA with password type sends aes(code) and empty code */
    setup(&e);
    company(&e);
    mock_add(&e.m, "/api/v1/login", 200, NEXT("{\"action\":\"2FA\",\"auth_list\":[\"password\"]}"), NULL);
    fl_login_password(&e.l, FL_METHOD_PASSWORD, "email", "a@acme.test", "x");
    mock_add(&e.m, "/api/v1/login/mfa/verify", 200, DONE, NULL);
    mock_add(&e.m, "/api/v1/config/client", 200, CFG_CLIENT, NULL);
    fl_login_mfa_verify(&e.l, "password", "Abc123456");
    b = body_for(&e, "/api/v1/login/mfa/verify");
    CHECK_STR(fl_json_str(b, "password"), "4d02294fe25bcb2432d7fb666ad46b00");
    CHECK_STR(fl_json_str(b, "code"), "");
    cJSON_Delete(b);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    teardown(&e);

    /* --- LDAP -> SelectUser -> done */
    setup(&e);
    company(&e);
    mock_add(&e.m, "/api/v1/login", 200,
             NEXT("{\"action\":\"SelectUser\",\"select_user_list\":[{\"select_uid\":\"u1\",\"name\":\"Alice A\"},"
                  "{\"select_uid\":42,\"name\":\"Alice B\",\"email\":\"b@acme.test\"}]}"), NULL);
    CHECK_INT(fl_login_password(&e.l, FL_METHOD_LDAP, NULL, "alice", "pw"), FL_OK);
    b = last_body(&e);
    CHECK_STR(fl_json_str(b, "account_type"), "ldap");
    cJSON_Delete(b);
    CHECK_INT(e.l.step, FL_STEP_SELECT_USER);
    CHECK_INT(e.l.user_count, 2);
    CHECK_STR(e.l.users[1].uid, "42");
    CHECK_STR(e.l.users[1].detail, "b@acme.test");
    mock_add(&e.m, "/api/v1/login/select", 200, DONE, NULL);
    mock_add(&e.m, "/api/v1/config/client", 200, CFG_CLIENT, NULL);
    CHECK_INT(fl_login_select_user(&e.l, 1), FL_OK);
    b = body_for(&e, "/api/v1/login/select");
    CHECK_STR(fl_json_str(b, "select_uid"), "42");
    cJSON_Delete(b);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    CHECK_INT(fl_login_select_user(&e.l, 5), FL_ERR_STATE);
    teardown(&e);

    /* --- RADIUS -> challenge -> done */
    setup(&e);
    company(&e);
    mock_add(&e.m, "/api/v1/login", 200, NEXT("{\"action\":\"RadiusChallenge\",\"account\":\"bob\"}"), NULL);
    CHECK_INT(fl_login_password(&e.l, FL_METHOD_RADIUS, NULL, "bob", "pw"), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_RADIUS_CHALLENGE);
    mock_add(&e.m, "/api/v1/login/radius/challenge", 200, DONE, NULL);
    mock_add(&e.m, "/api/v1/config/client", 200, CFG_CLIENT, NULL);
    CHECK_INT(fl_login_radius_answer(&e.l, "778899"), FL_OK);
    b = body_for(&e, "/api/v1/login/radius/challenge");
    CHECK_STR(fl_json_str(b, "username"), "bob");
    CHECK_STR(fl_json_str(b, "login_scene"), "feilian");
    cJSON_Delete(b);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    teardown(&e);

    /* --- ChangeInitPassword: skip allowed; then change -> GoToLink LoginPage */
    setup(&e);
    company(&e);
    mock_add(&e.m, "/api/v1/login", 200,
             NEXT("{\"action\":\"ChangeInitPassword\",\"can_skip\":true,\"password_rule\":\"8+ chars\"}"), NULL);
    fl_login_password(&e.l, FL_METHOD_PASSWORD, "userid", "carol", "init");
    CHECK_INT(e.l.step, FL_STEP_CHANGE_PASSWORD);
    CHECK(e.l.can_skip);
    CHECK_STR(e.l.password_rule, "8+ chars");
    mock_add(&e.m, "/api/v1/login/password/reset", 200, NEXT("{\"action\":\"GoToLink\",\"link\":\"LoginPage\"}"), NULL);
    CHECK_INT(fl_login_change_password(&e.l, "Abc123456"), FL_OK);
    b = last_body(&e);
    CHECK_STR(fl_json_str(b, "password"), "4d02294fe25bcb2432d7fb666ad46b00");
    cJSON_Delete(b);
    CHECK_INT(e.l.step, FL_STEP_CHOOSE);
    CHECK(strstr(e.l.message, "Password changed") != NULL);
    /* skip variant */
    mock_add(&e.m, "/api/v1/login", 200, NEXT("{\"action\":\"ChangeInitPassword\",\"can_skip\":true}"), NULL);
    fl_login_password(&e.l, FL_METHOD_PASSWORD, "userid", "carol", "init");
    mock_add(&e.m, "/api/v1/login/skip", 200, DONE, NULL);
    mock_add(&e.m, "/api/v1/config/client", 200, CFG_CLIENT, NULL);
    CHECK_INT(fl_login_skip_change_password(&e.l), FL_OK);
    CHECK_STR(req_for(&e, "/api/v1/login/skip")->body, "{\"action\":\"ChangeInitPassword\"}");
    CHECK_INT(e.l.step, FL_STEP_DONE);
    /* ForgetPassword is never skippable */
    cJSON *fp = cJSON_Parse("{\"action\":\"ForgetPassword\",\"can_skip\":true}");
    fl_login_apply_next(&e.l, fp);
    cJSON_Delete(fp);
    CHECK_INT(e.l.step, FL_STEP_CHANGE_PASSWORD);
    CHECK(!e.l.can_skip);
    CHECK_INT(fl_login_skip_change_password(&e.l), FL_ERR_STATE);
    teardown(&e);

    /* --- SMS code as first factor; TOTP as first factor */
    setup(&e);
    company(&e);
    mock_add(&e.m, "/api/v1/login/send", 200, "{\"code\":0}", NULL);
    CHECK_INT(fl_login_code_send(&e.l, FL_METHOD_SMS, "13800000000"), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_CODE_SENT);
    b = last_body(&e);
    CHECK_STR(fl_json_str(b, "account_type"), "mobile");
    CHECK_STR(fl_json_str(b, "login_type"), "mobile");
    cJSON_Delete(b);
    mock_add(&e.m, "/api/v1/login/verify", 200, DONE, NULL);
    mock_add(&e.m, "/api/v1/config/client", 200, CFG_CLIENT, NULL);
    CHECK_INT(fl_login_code_verify(&e.l, "424242"), FL_OK);
    b = body_for(&e, "/api/v1/login/verify");
    CHECK_STR(fl_json_str(b, "code"), "424242");
    CHECK_STR(fl_json_str(b, "account"), "13800000000");
    cJSON_Delete(b);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    e.cfg.logged_in = 0;
    fl_login_back(&e.l);
    mock_add(&e.m, "/api/v1/login/verify", 200, NEXT("{\"action\":\"main\"}"), NULL);
    mock_add(&e.m, "/api/v1/config/client", 200, CFG_CLIENT, NULL);
    CHECK_INT(fl_login_totp(&e.l, "userid", "dave", "123456"), FL_OK);
    b = body_for(&e, "/api/v1/login/verify");
    CHECK_STR(fl_json_str(b, "login_type"), "otp");
    cJSON_Delete(b);
    /* F3: next.action "main" = signed in (user's reference client) */
    CHECK_INT(e.l.step, FL_STEP_DONE);
    teardown(&e);

    /* --- errors */
    setup(&e);
    company(&e);
    mock_add(&e.m, "/api/v1/login", 200, "{\"code\":20001,\"message\":\"bad password\"}", NULL);
    CHECK_INT(fl_login_password(&e.l, FL_METHOD_PASSWORD, "userid", "x", "y"), 20001);
    CHECK_INT(e.l.step, FL_STEP_CHOOSE);
    CHECK(strstr(e.l.message, "bad password") != NULL);
    mock_add(&e.m, "/api/v1/login", 200, NEXT("{\"action\":\"OpenWebview\",\"link\":\"https://x/complete\"}"), NULL);
    fl_login_password(&e.l, FL_METHOD_PASSWORD, "userid", "x", "y");
    CHECK_INT(e.l.step, FL_STEP_WEBVIEW);
    CHECK_STR(e.l.link, "https://x/complete");
    mock_add(&e.m, "/api/v1/login", 200, NEXT("{\"action\":\"quick\"}"), NULL);
    CHECK_INT(fl_login_password(&e.l, FL_METHOD_PASSWORD, "userid", "x", "y"), FL_ERR_STATE);
    CHECK_INT(e.l.step, FL_STEP_ERROR);
    teardown(&e);

    /* --- company not found stays on the company screen; settings failure still offers password */
    setup(&e);
    mock_add(&e.m, FL_MATCH_URL_PRIMARY, 200, "{\"code\":10001,\"message\":\"no such company\"}", NULL);
    CHECK_INT(fl_login_set_company(&e.l, "zzz"), 10001);
    CHECK_INT(e.l.step, FL_STEP_NEED_COMPANY);
    CHECK(strstr(e.l.message, "no such company") != NULL);
    mock_add(&e.m, FL_MATCH_URL_PRIMARY, 200, MATCH_OK, NULL);
    mock_add(&e.m, "/api/login/setting", 500, "oops", NULL);
    CHECK(fl_login_set_company(&e.l, "acme") != FL_OK);
    CHECK_INT(e.l.step, FL_STEP_CHOOSE);
    CHECK(e.l.method_enabled[FL_METHOD_PASSWORD]);
    /* stored session still alive -> DONE without login */
    e.cfg.logged_in = 1;
    mock_add(&e.m, "/api/info/ping", 200, "{\"code\":0}", NULL);
    CHECK_INT(fl_login_start(&e.l), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    teardown(&e);

    /* --- session persistence: login saves, the next launch resumes.
     * Regression: the best-effort signing-rules fetch after login used to
     * be able to clear logged_in (101) before the save, so the saved
     * config said logged_in=false and every launch asked for a password.
     * The session cookie here also has no Path attribute. */
    char dir[] = "/tmp/fl-session-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char path[300];
    snprintf(path, sizeof path, "%s/config.json", dir);
    setup(&e);
    fl_set_str(&e.cfg.path, path);
    e.c.autosave = 1;
    company(&e);
    mock_add(&e.m, "/api/v1/login", 200, NEXT("{\"action\":\"main\"}"), "vpn-token=jwtSaved");
    mock_add(&e.m, "/api/v1/config/client", 200, "{\"code\":101,\"message\":\"kicked\"}", NULL);
    CHECK_INT(fl_login_password(&e.l, FL_METHOD_PASSWORD, "email", "alice@acme.test", "x"), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    CHECK_INT(e.cfg.logged_in, 1);
    struct stat st;
    CHECK(stat(path, &st) == 0);
    CHECK_INT(st.st_mode & 0777, 0600);
    teardown(&e);

    /* next launch: reload, transient ping failure keeps the session,
     * then a good ping resumes with the saved cookie and no password */
    setup(&e);
    char err[200] = "";
    CHECK_INT(fl_config_load(&e.cfg, path, err, sizeof err), 0);
    e.c.autosave = 1;
    CHECK_INT(e.cfg.logged_in, 1);
    CHECK_STR(fl_jar_get(&e.cfg.jar, "vpn.acme.test", "vpn-token"), "jwtSaved");
    mock_add(&e.m, "/api/info/ping", 502, "<html>bad gateway</html>", NULL);
    CHECK_INT(fl_login_start(&e.l), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    CHECK_INT(e.cfg.logged_in, 1);
    const char *cookie = mock_header(mock_last(&e.m), "Cookie");
    CHECK(cookie && strstr(cookie, "vpn-token=jwtSaved") != NULL);
    mock_add(&e.m, "/api/info/ping", 200, "{\"code\":0}", NULL);
    CHECK_INT(fl_login_start(&e.l), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    CHECK_INT(mock_pending(&e.m), 0);   /* no login/setting request was needed */
    teardown(&e);

    /* older config: cookies saved but the logged_in flag lost -> resume */
    setup(&e);
    CHECK_INT(fl_config_load(&e.cfg, path, err, sizeof err), 0);
    e.c.autosave = 1;
    e.cfg.logged_in = 0;
    mock_add(&e.m, "/api/info/ping", 200, "{\"code\":0}", NULL);
    CHECK_INT(fl_login_start(&e.l), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    CHECK_INT(e.cfg.logged_in, 1);
    teardown(&e);

    /* definitive rejection (101) clears the session and persists that */
    setup(&e);
    CHECK_INT(fl_config_load(&e.cfg, path, err, sizeof err), 0);
    e.c.autosave = 1;
    mock_add(&e.m, "/api/info/ping", 200, "{\"code\":101,\"message\":\"kicked\"}", NULL);
    mock_add(&e.m, "/api/login/setting", 200, SETTING, NULL);
    CHECK_INT(fl_login_start(&e.l), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_CHOOSE);
    CHECK_INT(e.cfg.logged_in, 0);
    CHECK(fl_jar_get(&e.cfg.jar, "vpn.acme.test", "vpn-token") == NULL);
    CHECK(strstr(e.l.message, "Session expired") != NULL);
    teardown(&e);
    setup(&e);
    CHECK_INT(fl_config_load(&e.cfg, path, err, sizeof err), 0);
    CHECK_INT(e.cfg.logged_in, 0);
    teardown(&e);
    unlink(path);
    rmdir(dir);

    /* --- QR login: start -> ensure -> alert refreshes -> age refresh -> success */
    setup(&e);
    test_now = 1700000000LL;
    e.c.clock = mutable_clock;
    company(&e);
    mock_add(&e.m, "/api/login/token", 200,
             "{\"code\":0,\"data\":{\"token\":\"tok1\",\"scan_code_login_url\":\"https://vpn.acme.test/scan\"}}",
             NULL);
    CHECK_INT(fl_login_qr_start(&e.l), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_QR);
    CHECK(e.l.poll_active);
    CHECK_STR(e.l.qr_token, "tok1");
    CHECK_STR(e.l.qr_url, "https://vpn.acme.test/scan?token=tok1");
    mock_add(&e.m, "/api/login/token/check", 200, "{\"code\":0,\"data\":{\"result\":\"ensure\"}}", NULL);
    CHECK_INT(fl_login_qr_poll(&e.l), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_QR);
    CHECK(strstr(e.l.message, "confirm") != NULL);
    CHECK(strstr(req_for(&e, "/api/login/token/check")->url, "token=tok1") != NULL);
    CHECK(strstr(req_for(&e, "/api/login/token/check")->url, "login_scene=feilian") != NULL);
    /* alert: expired/rejected -> a fresh token is fetched */
    mock_add(&e.m, "/api/login/token/check", 200,
             "{\"code\":0,\"data\":{\"result\":\"alert\",\"message\":\"code expired\"}}", NULL);
    mock_add(&e.m, "/api/login/token", 200,
             "{\"code\":0,\"data\":{\"token\":\"tok2\",\"scan_code_login_url\":\"https://vpn.acme.test/scan\"}}",
             NULL);
    CHECK_INT(fl_login_qr_poll(&e.l), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_QR);
    CHECK_STR(e.l.qr_token, "tok2");
    CHECK(strstr(e.l.qr_url, "token=tok2") != NULL);
    CHECK(strstr(e.l.message, "code expired") != NULL);
    /* token older than 60 s: poll refreshes instead of checking */
    test_now += 61;
    mock_add(&e.m, "/api/login/token", 200,
             "{\"code\":0,\"data\":{\"token\":\"tok3\",\"scan_code_login_url\":\"https://vpn.acme.test/scan?x=1\"}}",
             NULL);
    CHECK_INT(fl_login_qr_poll(&e.l), FL_OK);
    CHECK_STR(e.l.qr_token, "tok3");
    CHECK_STR(e.l.qr_url, "https://vpn.acme.test/scan?x=1&token=tok3");
    mock_add(&e.m, "/api/login/token/check", 200, "{\"code\":0,\"data\":{\"result\":\"success\"}}",
             "vpn-token=jwtQR; Path=/");
    mock_add(&e.m, "/api/v1/config/client", 200, CFG_CLIENT, NULL);
    CHECK_INT(fl_login_qr_poll(&e.l), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    CHECK_INT(e.cfg.logged_in, 1);
    CHECK(!e.l.poll_active);
    CHECK(e.l.qr_token == NULL);
    CHECK_INT(mock_pending(&e.m), 0);
    teardown(&e);

    /* --- SSO login: PKCE link -> pending poll -> success */
    setup(&e);
    company(&e);
    mock_add(&e.m, "/api/tpslogin/link", 200,
             "{\"code\":0,\"data\":{\"login_url\":\"https://idp.example/auth?x=1\","
             "\"token\":\"poll1\",\"alias_key\":\"lark\"}}", NULL);
    CHECK_INT(fl_login_sso_start(&e.l, "lark"), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_SSO);
    CHECK(e.l.poll_active);
    CHECK_STR(e.l.sso_url, "https://idp.example/auth?x=1");
    CHECK_STR(e.l.sso_alias, "lark");
    CHECK(e.c.pkce_verifier != NULL);
    const mock_req *linkq = req_for(&e, "/api/tpslogin/link");
    CHECK(strstr(linkq->url, "alias_key=lark") != NULL);
    CHECK(strstr(linkq->url, "code_challenge_method=S256") != NULL);
    char *want_ch = fl_pkce_challenge(e.c.pkce_verifier);
    CHECK(want_ch && strstr(linkq->url, want_ch) != NULL);
    free(want_ch);
    mock_add(&e.m, "/api/tpslogin/token/check", 200, "{\"code\":0,\"data\":{\"result\":\"pending\"}}", NULL);
    CHECK_INT(fl_login_sso_poll(&e.l), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_SSO);
    b = body_for(&e, "/api/tpslogin/token/check");
    CHECK_STR(fl_json_str(b, "token"), "poll1");
    cJSON_Delete(b);
    mock_add(&e.m, "/api/tpslogin/token/check", 200,
             "{\"code\":0,\"data\":{\"result\":\"success\",\"next\":{\"action\":\"main\"}}}", NULL);
    mock_add(&e.m, "/api/v1/config/client", 200, CFG_CLIENT, NULL);
    CHECK_INT(fl_login_sso_poll(&e.l), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    CHECK_INT(e.cfg.logged_in, 1);
    CHECK(!e.l.poll_active);
    CHECK(e.c.pkce_verifier == NULL);   /* verifier wiped after use */
    CHECK_INT(mock_pending(&e.m), 0);
    teardown(&e);

    /* --- SSO callback URL completion */
    setup(&e);
    company(&e);
    mock_add(&e.m, "/api/tpslogin/link", 200,
             "{\"code\":0,\"data\":{\"login_url\":\"https://idp.example/auth\",\"token\":\"poll2\"}}", NULL);
    CHECK_INT(fl_login_sso_start(&e.l, NULL), FL_OK);   /* first known alias */
    CHECK_STR(e.l.sso_alias, "lark");
    mock_add(&e.m, "/api/tpslogin/device/callback", 200, DONE, NULL);
    mock_add(&e.m, "/api/v1/config/client", 200, CFG_CLIENT, NULL);
    CHECK_INT(fl_login_sso_callback_url(&e.l,
                                        "corplink://login/callback?code=abc%20123&state=s1&alias_key=lark"),
              FL_OK);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    b = body_for(&e, "/api/tpslogin/device/callback");
    CHECK_STR(fl_json_str(b, "code"), "abc 123");
    CHECK_STR(fl_json_str(b, "state"), "s1");
    CHECK_STR(fl_json_str(b, "alias_key"), "lark");
    CHECK(fl_json_str(b, "code_verifier") && strlen(fl_json_str(b, "code_verifier")) == 43);
    cJSON_Delete(b);
    teardown(&e);

    /* --- EULA: unsigned agreements are signed, signed ones skipped */
    setup(&e);
    company(&e);
    mock_add(&e.m, "/api/v1/login", 200, DONE, NULL);
    mock_add(&e.m, "/api/v1/config/client", 200, CFG_CLIENT, NULL);
    CHECK_INT(fl_login_password(&e.l, FL_METHOD_PASSWORD, "email", "alice@acme.test", "x"), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    mock_add(&e.m, "/api/v1/config/agreement", 200, "{\"code\":0,\"data\":{\"enable\":true}}", NULL);
    mock_add(&e.m, "/api/v2/agreement/signlist", 200,
             "{\"code\":0,\"data\":[{\"id\":7,\"signed\":false},{\"id\":8,\"signed\":true},"
             "{\"agreement_id\":\"a9\"}]}", NULL);
    mock_add(&e.m, "/api/v2/agreement/sign", 200, "{\"code\":0}", NULL);
    CHECK_INT(fl_login_eula_check(&e.l), FL_OK);
    CHECK_INT(e.l.eula_checked, 1);
    CHECK_INT(e.l.eula_unsigned, 2);
    CHECK_INT(e.l.eula_signed, 2);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    CHECK_INT(e.cfg.logged_in, 1);
    b = body_for(&e, "/api/v2/agreement/sign");
    const cJSON *ids = cJSON_GetObjectItemCaseSensitive(b, "agreement_ids");
    CHECK_INT(cJSON_GetArraySize(ids), 2);
    CHECK_INT(cJSON_GetArrayItem(ids, 0)->valueint, 7);
    CHECK_STR(cJSON_GetArrayItem(ids, 1)->valuestring, "a9");
    cJSON_Delete(b);
    CHECK_INT(mock_pending(&e.m), 0);
    teardown(&e);

    /* --- EULA: nothing unsigned -> no sign call */
    setup(&e);
    company(&e);
    e.cfg.logged_in = 1;
    e.l.step = FL_STEP_DONE;
    mock_add(&e.m, "/api/v1/config/agreement", 200, "{\"code\":0,\"data\":{\"enable\":true}}", NULL);
    mock_add(&e.m, "/api/v2/agreement/signlist", 200, "{\"code\":0,\"data\":[]}", NULL);
    int nreq_before = e.m.nreqs;
    CHECK_INT(fl_login_eula_check(&e.l), FL_OK);
    CHECK_INT(e.l.eula_unsigned, 0);
    CHECK_INT(e.l.eula_signed, 0);
    CHECK_INT(e.m.nreqs, nreq_before + 2);   /* config + signlist, no sign */
    teardown(&e);

    /* --- EULA: endpoint errors never block or undo the login */
    setup(&e);
    company(&e);
    e.cfg.logged_in = 1;
    e.l.step = FL_STEP_DONE;
    mock_add(&e.m, "/api/v1/config/agreement", 500, "oops", NULL);
    mock_add(&e.m, "/api/v2/agreement/signlist", 200, "{\"code\":101,\"message\":\"kicked\"}", NULL);
    CHECK_INT(fl_login_eula_check(&e.l), FL_OK);
    CHECK_INT(e.l.step, FL_STEP_DONE);
    CHECK_INT(e.cfg.logged_in, 1);   /* preserved despite the 101 */
    CHECK_INT(e.l.eula_signed, 0);
    teardown(&e);

    /* --- EULA: disabled by tenant config -> signlist not even fetched */
    setup(&e);
    company(&e);
    e.cfg.logged_in = 1;
    e.l.step = FL_STEP_DONE;
    mock_add(&e.m, "/api/v1/config/agreement", 200, "{\"code\":0,\"data\":{\"enable\":false}}", NULL);
    nreq_before = e.m.nreqs;
    CHECK_INT(fl_login_eula_check(&e.l), FL_OK);
    CHECK_INT(e.m.nreqs, nreq_before + 1);
    CHECK_INT(e.l.eula_unsigned, 0);
    teardown(&e);
}

/* ---------------------------------------------------------------------------
 * Spoofing: run a full login + VPN list and assert that every request reports
 * Windows and that nothing about the real machine is on the wire. The test
 * reads the real uname/hostname ITSELF (test code only) to look for leaks. */
static int contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return 0;
    size_t n = strlen(needle);
    for (const char *p = hay; *p; p++)
        if (!strncasecmp(p, needle, n)) return 1;
    return 0;
}

static int req_leaks(const mock_req *q, const char *needle) {
    if (contains_ci(q->url, needle) || contains_ci(q->body, needle)) return 1;
    for (int i = 0; i < q->nh; i++)
        if (contains_ci(q->hval[i], needle)) return 1;
    return 0;
}

/* F3: the reported OS is selectable. For EVERY profile: the whole login +
 * VPN list + logout sequence carries that profile's coherent identity and
 * nothing from the real machine. */
static void spoof_one(fl_os_kind os) {
    static const struct {
        const char *ua, *os_q, *osv_q, *name_prefix;
        size_t name_len;
        int android_q;
    } X[FL_OS_COUNT] = {
        [FL_OS_WINDOWS] = { "CorpLink/3.2.16 (windows; Windows 10.0.19045; en)", "os=Windows", "os_version=10.0.19045",
                            "DESKTOP-", 15, 0 },
        [FL_OS_MACOS] = { "CorpLink/3.2.16 (macos; macOS 14.6.1; en)", "os=Mac", "os_version=14.6.1",
                          "MacBook-Pro-", 16, 0 },
        [FL_OS_ANDROID] = { "CorpLink/201000 (GooglePixel; Android 10; en)", "os=Android", "os_version=10",
                            "Pixel 4", 7, 1 },
    };
    env e;
    setup(&e);
    CHECK_INT(fl_config_set_os(&e.cfg, (int)os), 1);
    CHECK_INT(fl_config_os(&e.cfg), (int)os);
    fl_set_str(&e.cfg.device_id, NULL);
    CHECK_INT(fl_config_ensure_device(&e.cfg), os == FL_OS_WINDOWS ? 1 : 1);
    CHECK_INT(strlen(e.cfg.device_id), 32);
    CHECK(!strncmp(e.cfg.device_name, X[os].name_prefix, strlen(X[os].name_prefix)));
    CHECK_INT(strlen(e.cfg.device_name), X[os].name_len);

    company(&e);
    mock_add(&e.m, "/api/v1/login", 200, DONE, NULL);
    mock_add(&e.m, "/api/v1/config/client", 200, CFG_CLIENT, NULL);
    fl_login_password(&e.l, FL_METHOD_PASSWORD, "email", "alice@acme.test", "pw");
    mock_add(&e.m, "/api/v1/login/mfa/send", 200, "{\"code\":0}", NULL);
    fl_login_mfa_send(&e.l, "email");
    mock_add(&e.m, "/api/vpn/list", 200, "{\"code\":0,\"data\":[]}", NULL);
    fl_vpn_list vl;
    fl_resp r;
    fl_api_vpn_list(&e.c, &vl, &r);
    fl_resp_free(&r);
    fl_vpn_list_free(&vl);
    mock_add(&e.m, "/api/logout", 200, "{\"code\":0}", NULL);
    fl_login_logout(&e.l);
    CHECK(e.m.nreqs >= 7);

    struct utsname u;
    char host[256] = "";
    int have_uts = uname(&u) == 0;   /* NO-SYSINFO-OK: test reads it only to prove it never leaks */
    gethostname(host, sizeof host - 1);
    int with_query = 0;
    for (int i = 0; i < e.m.nreqs; i++) {
        const mock_req *q = &e.m.reqs[i];
        const char *ua = mock_header(q, "User-Agent");
        CHECK_STR(ua, X[os].ua);
        if (strstr(q->url, "os=")) {
            with_query++;
            CHECK(strstr(q->url, X[os].os_q) != NULL);
            CHECK(strstr(q->url, X[os].osv_q) != NULL);
        }
        if (strstr(q->url, "/api/vpn/list")) {
            /* the Android client's query set vs the desktop daemon's */
            CHECK_INT(strstr(q->url, "os_version_patch=") != NULL, X[os].android_q);
            CHECK_INT(strstr(q->url, "soc=") != NULL, !X[os].android_q);
            CHECK(strstr(q->url, X[os].android_q ? "build_number=2008" : "build_number=8362") != NULL);
        }
        CHECK(!req_leaks(q, "linux"));
        CHECK(!req_leaks(q, "aarch64"));
        CHECK(!req_leaks(q, "ubuntu"));
        CHECK(!req_leaks(q, "debian"));
        if (os != FL_OS_WINDOWS) CHECK(!req_leaks(q, "Windows"));
        if (os != FL_OS_MACOS) CHECK(!req_leaks(q, "macOS"));
        if (os != FL_OS_ANDROID) CHECK(!req_leaks(q, "Android"));
        if (have_uts) {
            CHECK(!req_leaks(q, u.release));
            if (strlen(u.nodename) >= 4) CHECK(!req_leaks(q, u.nodename));
        }
        if (strlen(host) >= 4) CHECK(!req_leaks(q, host));
    }
    CHECK(with_query >= 3);   /* mfa/send, vpn/list, logout */
    teardown(&e);
}

void suite_spoof(void) {
    for (int k = 0; k < FL_OS_COUNT; k++) spoof_one((fl_os_kind)k);

    /* parsing of the selector */
    int known;
    CHECK_INT(fl_spoof_os_parse("MacOS", &known), FL_OS_MACOS);
    CHECK_INT(known, 1);
    CHECK_INT(fl_spoof_os_parse("darwin", NULL), FL_OS_MACOS);
    CHECK_INT(fl_spoof_os_parse("Android", NULL), FL_OS_ANDROID);
    CHECK_INT(fl_spoof_os_parse("Windows", NULL), FL_OS_WINDOWS);   /* F1/F2 configs stored "Windows" */
    CHECK_INT(fl_spoof_os_parse("linux", &known), FL_OS_WINDOWS);
    CHECK_INT(known, 0);
    CHECK_INT(fl_spoof_os_parse(NULL, NULL), FL_OS_WINDOWS);         /* default */

    /* switching the profile regenerates the device name, keeps the id */
    env e;
    setup(&e);
    char id[40];
    fl_strlcpy(id, e.cfg.device_id, sizeof id);
    fl_config_ensure_device(&e.cfg);
    CHECK(!strncmp(e.cfg.device_name, "DESKTOP-", 8));
    fl_config_set_os(&e.cfg, FL_OS_ANDROID);
    CHECK_STR(e.cfg.device_name, "Pixel 4");
    CHECK_STR(e.cfg.device_id, id);
    fl_config_set_os(&e.cfg, FL_OS_WINDOWS);
    CHECK(!strncmp(e.cfg.device_name, "DESKTOP-", 8));
    CHECK_STR(e.cfg.device_id, id);

    /* config `spoof` overrides reach the wire, `os` stays a selector */
    company(&e);
    fl_set_str(&e.cfg.spoof.os_version, "10.0.22631");
    fl_set_str(&e.cfg.spoof.model, "Surface Laptop 5");
    mock_add(&e.m, "/api/info/ping", 200, "{\"code\":0}", NULL);
    fl_resp r;
    fl_api_ping(&e.c, &r);
    fl_resp_free(&r);
    const mock_req *q = mock_last(&e.m);
    CHECK(strstr(q->url, "os_version=10.0.22631") != NULL);
    CHECK(strstr(q->url, "model=Surface+Laptop+5") != NULL);
    CHECK(strstr(q->url, "os=Windows&") != NULL);
    CHECK_STR(mock_header(q, "User-Agent"), "CorpLink/3.2.16 (windows; Windows 10.0.22631; en)");
    teardown(&e);
}
