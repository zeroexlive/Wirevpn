/* API layer against the mock transport. */
#include "test.h"
#include "mock_http.h"
#include "fl_api.h"
#include "fl_crypto.h"
#include "fl_util.h"

#include <stdlib.h>
#include <string.h>

static long long fixed_clock(void *u) { (void)u; return 1700000000LL; }

#define MATCH_OK "{\"code\":0,\"data\":{\"name\":\"Acme\",\"domain\":\"vpn.acme.test\",\"enable_self_signed\":false," \
                 "\"enable_public_key\":false,\"spa_port\":\"0\",\"enable_spa\":false}}"

static void setup(fl_config *cfg, fl_client *c, mock_http *m) {
    fl_config_init(cfg);
    fl_set_str(&cfg->device_id, "0123456789abcdef0123456789abcdef");
    fl_set_str(&cfg->device_name, "DESKTOP-ABC1234");
    mock_init(m);
    fl_client_init(c, cfg, mock_transport(m));
    c->clock = fixed_clock;
}

static void teardown(fl_config *cfg, fl_client *c, mock_http *m) {
    fl_client_free(c);
    fl_config_free(cfg);
    mock_free(m);
}

static int url_has(const mock_req *r, const char *needle) { return r && r->url && strstr(r->url, needle) != NULL; }

void suite_api(void) {
    fl_config cfg;
    fl_client c;
    mock_http m;
    fl_resp r;

    /* --- /api/match: primary down -> volcengine fallback, unit split, https forced */
    setup(&cfg, &c, &m);
    mock_add(&m, FL_MATCH_URL_PRIMARY, 0, NULL, NULL);
    mock_add(&m, FL_MATCH_URL_FALLBACK, 200, MATCH_OK, NULL);
    CHECK_INT(fl_api_match(&c, "  ACME/unit42 ", &r), FL_OK);
    fl_resp_free(&r);
    CHECK_INT(m.nreqs, 2);
    CHECK(url_has(&m.reqs[0], "corplink.isealsuite.com/api/match?"));
    CHECK(url_has(&m.reqs[1], "corplink.volcengine.cn/api/match?"));
    CHECK(url_has(&m.reqs[1], "language=en"));
    CHECK_STR(m.reqs[1].body, "{\"code\":\"ACME\"}");
    CHECK_STR(mock_header(&m.reqs[1], "Content-Type"), "application/json");
    CHECK_STR(cfg.company.code, "ACME");
    CHECK_STR(cfg.company.unit_union_id, "unit42");
    CHECK_STR(cfg.company.domain, "https://vpn.acme.test");
    CHECK_INT(cfg.company.spa_port, 0);
    teardown(&cfg, &c, &m);

    /* --- /api/match: the primary answered (unknown company) -> no fallback */
    setup(&cfg, &c, &m);
    mock_add(&m, FL_MATCH_URL_PRIMARY, 200, "{\"code\":10001,\"message\":\"company not found\"}", NULL);
    CHECK_INT(fl_api_match(&c, "nope", &r), 10001);
    CHECK_STR(r.message, "company not found");
    fl_resp_free(&r);
    CHECK_INT(m.nreqs, 1);
    CHECK(cfg.company.domain == NULL);
    /* empty code is rejected locally */
    CHECK_INT(fl_api_match(&c, "  /x", &r), FL_ERR_STATE);
    fl_resp_free(&r);
    teardown(&cfg, &c, &m);

    /* --- tenant call decoration: base params, UA, cookies, csrf, Date offset */
    setup(&cfg, &c, &m);
    fl_set_str(&cfg.company.code, "acme");
    fl_set_str(&cfg.company.domain, "https://vpn.acme.test/");
    mock_add(&m, "/api/login/setting", 200, "{\"code\":0,\"data\":{}}", "csrf-token=tok123; Path=/");
    m.routes[0].date = fl_strdup("Tue, 14 Nov 2023 22:13:30 GMT");   /* 1700000010: server 10 s ahead */
    CHECK_INT(fl_api_login_setting(&c, &r), FL_OK);
    fl_resp_free(&r);
    const mock_req *q = mock_last(&m);
    CHECK_STR(q->method, "GET");
    /* F3: 3.2.16 login calls carry no query (user's reference client) */
    CHECK_STR(q->url, "https://vpn.acme.test/api/login/setting");
    CHECK_STR(mock_header(q, "Origin"), "https://vpn.acme.test");
    CHECK_STR(mock_header(q, "Referer"), "https://vpn.acme.test/");
    CHECK_STR(mock_header(q, "Accept-Language"), "en-US");
    CHECK_STR(mock_header(q, "User-Agent"), "CorpLink/3.2.16 (windows; Windows 10.0.19045; en)");
    CHECK_STR(mock_header(q, "Cookie"), "device_id=0123456789abcdef0123456789abcdef; device_name=DESKTOP-ABC1234");
    CHECK(mock_header(q, "csrf-token") == NULL);
    CHECK(mock_header(q, "Sign") == NULL);
    CHECK_INT(cfg.server_time_offset, 10);
    /* next call echoes csrf, uses server time */
    mock_add(&m, "/api/info/ping", 200, "{\"code\":0}", NULL);
    CHECK_INT(fl_api_ping(&c, &r), FL_OK);
    fl_resp_free(&r);
    q = mock_last(&m);
    CHECK_STR(mock_header(q, "csrf-token"), "tok123");
    CHECK(strstr(mock_header(q, "Cookie"), "csrf-token=tok123") != NULL);
    CHECK(url_has(q, "timestamp=1700000010"));
    /* the full desktop base set still decorates non-login tenant calls */
    CHECK_STR(q->url, "https://vpn.acme.test/api/info/ping?app_version=3.2.16&brand=LENOVO&build_number=8362"
                      "&client_source=FeiLian&language=en&model=ThinkPad+T14+Gen+2&os=Windows&os_release=Windows+10+Pro"
                      "&os_version=10.0.19045&soc=x86_64&timestamp=1700000010");

    /* --- envelope handling */
    mock_add(&m, "/api/info/ping", 200, "[1,2]", NULL);                 /* no envelope -> data */
    CHECK_INT(fl_api_ping(&c, &r), FL_OK);
    CHECK(cJSON_IsArray(r.data));
    fl_resp_free(&r);
    mock_add(&m, "/api/info/ping", 502, "<html>bad gateway</html>", NULL);
    CHECK_INT(fl_api_ping(&c, &r), FL_ERR_HTTP);
    CHECK_INT(r.http_status, 502);
    fl_resp_free(&r);
    mock_add(&m, "/api/info/ping", 0, NULL, NULL);
    CHECK_INT(fl_api_ping(&c, &r), FL_ERR_TRANSPORT);
    fl_resp_free(&r);
    cfg.logged_in = 1;
    mock_add(&m, "/api/info/ping", 200, "{\"code\":101,\"message\":\"kicked\",\"data\":{\"scene\":\"admin_kick_out\"}}", NULL);
    CHECK_INT(fl_api_ping(&c, &r), FL_CODE_SESSION_INVALID);
    CHECK_INT(cfg.logged_in, 0);
    fl_resp_free(&r);

    /* --- VPN list: unsigned without secret (warning), signed with secret */
    const char *VL = "{\"code\":0,\"data\":[{\"id\":7,\"name\":\"hk-1\",\"display_name\":\"Hong Kong 1\",\"ip\":\"1.2.3.4\","
                     "\"vpn_port\":8001,\"api_port\":8443,\"protocol_mode\":2,\"mode\":1,\"timeout\":1800},"
                     "{\"id\":\"8\",\"name\":\"sg\",\"en_name\":\"Singapore\",\"ip\":\"5.6.7.8\",\"vpn_port\":\"8002\","
                     "\"api_port\":8444,\"exclude\":true}]}";
    mock_add(&m, "/api/vpn/list", 200, VL, NULL);
    fl_vpn_list vl;
    CHECK_INT(fl_api_vpn_list(&c, &vl, &r), FL_OK);
    fl_resp_free(&r);
    CHECK(mock_header(mock_last(&m), "Sign") == NULL);
    CHECK(strstr(c.warn, "Sign") != NULL);
    CHECK_INT(vl.count, 2);
    CHECK_INT(vl.nodes[0].id, 7);
    CHECK_STR(vl.nodes[0].display_name, "Hong Kong 1");
    CHECK_INT(vl.nodes[0].api_port, 8443);
    CHECK_INT(vl.nodes[0].protocol_mode, 2);
    CHECK_INT(vl.nodes[1].id, 8);
    CHECK_STR(vl.nodes[1].display_name, "Singapore");
    CHECK_INT(vl.nodes[1].vpn_port, 8002);
    CHECK_INT(vl.nodes[1].exclude, 1);
    fl_vpn_list_free(&vl);

    fl_client_set_sign_secret(&c, (const uint8_t *)"feilian-c-test-secret", 21);
    mock_add(&m, "/api/vpn/list", 200, VL, NULL);
    CHECK_INT(fl_api_vpn_list(&c, &vl, &r), FL_OK);
    fl_resp_free(&r);
    fl_vpn_list_free(&vl);
    q = mock_last(&m);
    const char *sg = mock_header(q, "Sign");
    CHECK(sg && !strncmp(sg, "v1;CAEY/gMi", 11));   /* version 1, mask 510, 32-byte MAC */
    /* the header must be the signature of exactly what went on the wire */
    {
        char *host, *path, *query;
        fl_url_split(q->url, &host, &path, &query);
        fl_sign_input si = {0};
        si.method = "GET"; si.path = path; si.query = query;
        si.cookie = mock_header(q, "Cookie"); si.csrf_token = mock_header(q, "csrf-token");
        char *want = fl_sign_request((const uint8_t *)"feilian-c-test-secret", 21, "acme", cfg.device_id, 510, &si);
        CHECK_STR(sg, want);
        free(want); free(host); free(path); free(query);
    }

    /* --- client config: server signing rules replace the defaults */
    mock_add(&m, "/api/v1/config/client", 200,
             "{\"code\":0,\"data\":{\"signing_config\":{\"enable\":true,\"rules\":[{\"urls\":[\"/api/vpn/list\",\"/api/v1/*\"],"
             "\"enable_signing\":true,\"signing_input_params\":766}]}}}", NULL);
    CHECK_INT(fl_api_client_config(&c, &r), FL_OK);
    fl_resp_free(&r);
    uint64_t mask = 0;
    CHECK(fl_sign_rule_lookup(&cfg, "/api/vpn/list", &mask) && mask == 766);
    CHECK(fl_sign_rule_lookup(&cfg, "/api/v1/login", &mask) && mask == 766);
    CHECK(!fl_sign_rule_lookup(&cfg, "/vpn/conn", &mask));

    /* --- logout: code + logout_all=false, session cleared even on 302 */
    cfg.logged_in = 1;
    mock_add(&m, "/api/logout", 302, "", NULL);
    CHECK_INT(fl_api_logout(&c, &r), FL_OK);
    fl_resp_free(&r);
    CHECK(url_has(mock_last(&m), "code=acme"));
    CHECK(url_has(mock_last(&m), "logout_all=false"));
    CHECK_INT(cfg.logged_in, 0);
    CHECK_INT(cfg.jar.count, 0);
    CHECK_INT(mock_pending(&m), 0);
    teardown(&cfg, &c, &m);

    /* --- calls without a tenant fail locally, no request sent */
    setup(&cfg, &c, &m);
    CHECK_INT(fl_api_ping(&c, &r), FL_ERR_STATE);
    fl_resp_free(&r);
    CHECK_INT(m.nreqs, 0);
    teardown(&cfg, &c, &m);

    /* --- signing secret loading: env beats config; base64/hex/raw */
    fl_config_init(&cfg);
    fl_transport none = { 0 };
    fl_client_init(&c, &cfg, none);
    unsetenv(FL_SIGN_SECRET_ENV);
    CHECK_INT(fl_client_load_sign_secret(&c), 0);
    fl_set_str(&cfg.sign_secret, "hex:00ff");
    CHECK_INT(fl_client_load_sign_secret(&c), 1);
    CHECK_INT(c.sign_secret_len, 2);
    setenv(FL_SIGN_SECRET_ENV, "base64:Zm9vYmFy", 1);
    CHECK_INT(fl_client_load_sign_secret(&c), 1);
    CHECK(c.sign_secret_len == 6 && !memcmp(c.sign_secret, "foobar", 6));
    setenv(FL_SIGN_SECRET_ENV, "hex:zz", 1);
    CHECK_INT(fl_client_load_sign_secret(&c), -1);
    unsetenv(FL_SIGN_SECRET_ENV);
    fl_client_free(&c);
    fl_config_free(&cfg);
}
