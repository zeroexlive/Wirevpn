/* Phase F3 tests: e-mail login flow wire details (reference client), upstream
 * proxy dialers (mock SOCKS5 / HTTP proxies on 127.0.0.1), the user-space
 * TCP/IP stack, and proxy mode end to end through a fake WireGuard gateway.
 * Nothing here needs root or a network beyond loopback. */
#include "test.h"
#include "mock_http.h"
#include "fl_crypto.h"
#include "fl_login.h"
#include "fl_netstack.h"
#include "fl_proxy.h"
#include "fl_spoof.h"
#include "fl_upstream.h"
#include "fl_util.h"
#include "fl_vpn.h"
#include "fl_wg_crypto.h"
#include "fl_wg_noise.h"
#include "fl_wg_transport.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static long long fixed_clock3(void *u) { (void)u; return 1700000000LL; }

static void msleep(int ms) {
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

static long long mono(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ================================================================ login flow */

#define DBL(inner) "{\"code\":0,\"message\":\"ok\",\"data\":\"" inner "\"}"

void suite_f3login(void) {
    fl_config cfg;
    fl_client c;
    mock_http m;
    fl_login l;
    fl_config_init(&cfg);
    fl_set_str(&cfg.device_id, "00112233445566778899aabbccddeeff");
    fl_set_str(&cfg.device_name, "DESKTOP-TEST123");
    fl_set_str(&cfg.device_name_os, "windows");
    mock_init(&m);
    fl_client_init(&c, &cfg, mock_transport(&m));
    c.clock = fixed_clock3;
    fl_login_init(&l, &c);
    CHECK_INT(l.step, FL_STEP_NEED_COMPANY);

    /* 1. company code -> /api/match?language=en {code} */
    mock_add(&m, FL_MATCH_URL_PRIMARY, 200, "{\"code\":0,\"data\":{\"name\":\"Acme\",\"domain\":\"https://vpn.acme.test\"}}",
             NULL);
    mock_add(&m, "/api/login/setting", 200,
             "{\"code\":0,\"data\":{\"login_orders\":[\"feilian\",\"ldap\"],\"login_verify_type\":[\"password\"],"
             "\"login_account\":[\"email\",\"userid\"]}}",
             "admin-csrf-token=adm1; Path=/");
    CHECK_INT(fl_login_set_company(&l, "acme"), FL_OK);
    CHECK_STR(m.reqs[0].url, FL_MATCH_URL_PRIMARY "?language=en");
    CHECK_STR(m.reqs[0].body, "{\"code\":\"acme\"}");
    CHECK(mock_header(&m.reqs[0], "Origin") == NULL);        /* discovery host: no tenant origin yet */
    CHECK_STR(m.reqs[1].url, "https://vpn.acme.test/api/login/setting");
    CHECK_INT(l.step, FL_STEP_CHOOSE);
    CHECK(l.method_enabled[FL_METHOD_PASSWORD] && l.method_enabled[FL_METHOD_LDAP]);

    /* 2. e-mail + password (default account_type), double-envelope 2FA reply */
    mock_add(&m, "/api/v1/login", 200,
             DBL("{\\\"next\\\":{\\\"action\\\":\\\"2FA\\\",\\\"auth_list\\\":[\\\"email\\\",\\\"otp\\\"],"
                 "\\\"email\\\":\\\"a***@acme.test\\\"}}"),
             "csrf-token=c2; Path=/");
    CHECK_INT(fl_login_password(&l, FL_METHOD_PASSWORD, NULL, " alice@acme.test ", " S3cret! "), FL_OK);
    const mock_req *q = mock_last(&m);
    CHECK_STR(q->url, "https://vpn.acme.test/api/v1/login");      /* no query parameters */
    cJSON *b = cJSON_Parse(q->body);
    CHECK_STR(fl_json_str(b, "login_scene"), "feilian");
    CHECK_STR(fl_json_str(b, "account_type"), "email");
    CHECK_STR(fl_json_str(b, "account"), "alice@acme.test");
    char *enc = fl_password_encrypt("S3cret!");
    CHECK_STR(fl_json_str(b, "password"), enc);
    free(enc);
    cJSON_Delete(b);
    CHECK(strstr(q->body, "S3cret") == NULL);
    CHECK_STR(mock_header(q, "admin-csrf-token"), "adm1");
    CHECK_STR(mock_header(q, "Origin"), "https://vpn.acme.test");
    CHECK_STR(mock_header(q, "Referer"), "https://vpn.acme.test/");
    CHECK_INT(l.step, FL_STEP_MFA);
    CHECK_INT(l.mfa_count, 2);
    CHECK_STR(l.mfa_email, "a***@acme.test");

    /* 3. MFA send / verify: ?os=&os_version= only */
    mock_add(&m, "/api/v1/login/mfa/send", 200, "{\"code\":0}", NULL);
    CHECK_INT(fl_login_mfa_send(&l, "email"), FL_OK);
    q = mock_last(&m);
    CHECK_STR(q->url, "https://vpn.acme.test/api/v1/login/mfa/send?os=Windows&os_version=10.0.19045");
    CHECK_STR(mock_header(q, "csrf-token"), "c2");
    mock_add(&m, "/api/v1/login/mfa/verify", 200, DBL("{\\\"next\\\":{\\\"action\\\":\\\"main\\\"}}"), NULL);
    mock_add(&m, "/api/v1/config/client", 200, "{\"code\":0,\"data\":{}}", NULL);
    CHECK_INT(fl_login_mfa_verify(&l, "email", "123456"), FL_OK);
    q = &m.reqs[m.nreqs - 2];
    CHECK_STR(q->url, "https://vpn.acme.test/api/v1/login/mfa/verify?os=Windows&os_version=10.0.19045");
    b = cJSON_Parse(q->body);
    CHECK_STR(fl_json_str(b, "mfa_type"), "email");
    CHECK_STR(fl_json_str(b, "account"), "alice@acme.test");
    CHECK_STR(fl_json_str(b, "code"), "123456");
    cJSON_Delete(b);
    CHECK_INT(l.step, FL_STEP_DONE);                              /* "main" = signed in */
    CHECK_INT(cfg.logged_in, 1);
    CHECK_STR(cfg.last_account, "alice@acme.test");
    CHECK_STR(cfg.last_account_type, "email");

    /* 4. VPN-scene MFA verify (reference client: before connecting) */
    fl_resp r;
    mock_add(&m, "/api/mfa/code/verify", 200, "{\"code\":0}", NULL);
    CHECK_INT(fl_api_vpn_mfa_verify(&c, " 654321 ", NULL, &r), FL_OK);
    fl_resp_free(&r);
    q = mock_last(&m);
    CHECK_STR(q->url, "https://vpn.acme.test/api/mfa/code/verify");
    CHECK_STR(q->body, "{\"mfa_scene\":\"vpn\",\"code\":\"654321\",\"code_type\":\"otp\"}");
    mock_add(&m, "/api/mfa/type", 200, "{\"code\":0,\"data\":[\"otp\"]}", NULL);
    CHECK_INT(fl_api_mfa_types(&c, &r), FL_OK);
    CHECK(cJSON_IsArray(r.data));
    fl_resp_free(&r);

    /* 5. double envelope with a non-JSON string stays a string */
    mock_add(&m, "/api/info/ping", 200, "{\"code\":0,\"data\":\"pong\"}", NULL);
    CHECK_INT(fl_api_ping(&c, &r), FL_OK);
    CHECK(cJSON_IsString(r.data) && !strcmp(r.data->valuestring, "pong"));
    fl_resp_free(&r);

    /* 6. LDAP stays available */
    fl_login_back(&l);
    mock_add(&m, "/api/v1/login", 200, "{\"code\":0,\"data\":{\"next\":{\"action\":\"main\"}}}", NULL);
    mock_add(&m, "/api/v1/config/client", 200, "{\"code\":0,\"data\":{}}", NULL);
    CHECK_INT(fl_login_password(&l, FL_METHOD_LDAP, NULL, "alice", "pw"), FL_OK);
    b = cJSON_Parse(m.reqs[m.nreqs - 2].body);
    CHECK_STR(fl_json_str(b, "account_type"), "ldap");
    cJSON_Delete(b);
    CHECK_INT(l.step, FL_STEP_DONE);

    /* 7. upstream proxy is handed to the transport (no credentials in the URL) */
    fl_set_str(&cfg.upstream_proxy, "socks5://user:p%40ss@127.0.0.1:10808");
    mock_add(&m, "/api/info/ping", 200, "{\"code\":0}", NULL);
    CHECK_INT(fl_api_ping(&c, &r), FL_OK);
    fl_resp_free(&r);
    q = mock_last(&m);
    CHECK_STR(q->proxy, "socks5h://127.0.0.1:10808");
    CHECK_STR(q->proxy_user, "user");
    fl_set_str(&cfg.upstream_proxy, "http://proxy.lan:3128");
    mock_add(&m, "/api/info/ping", 200, "{\"code\":0}", NULL);
    fl_api_ping(&c, &r);
    fl_resp_free(&r);
    CHECK_STR(mock_last(&m)->proxy, "http://proxy.lan:3128");
    CHECK(mock_last(&m)->proxy_user == NULL);
    int before = m.nreqs;
    fl_set_str(&cfg.upstream_proxy, "ftp://nope:1");
    CHECK_INT(fl_api_ping(&c, &r), FL_ERR_TRANSPORT);
    CHECK(strstr(r.message, "unsupported scheme") != NULL);
    fl_resp_free(&r);
    CHECK_INT(m.nreqs, before);                                   /* nothing sent directly */
    fl_set_str(&cfg.upstream_proxy, NULL);
    mock_add(&m, "/api/info/ping", 200, "{\"code\":0}", NULL);
    fl_api_ping(&c, &r);
    fl_resp_free(&r);
    CHECK(mock_last(&m)->proxy == NULL);

    /* 8. config round trip of the F3 keys (object form of upstream_proxy) */
    char dir[] = "/tmp/fl-f3cfg-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char path[300];
    snprintf(path, sizeof path, "%s/config.json", dir);
    FILE *f = fopen(path, "w");
    fputs("{\"spoof\":{\"os\":\"android\"},\"vpn_mode\":\"proxy\",\"proxy_port\":7890,"
          "\"upstream_proxy\":{\"scheme\":\"socks5\",\"host\":\"127.0.0.1\",\"port\":10808,"
          "\"username\":\"u s\",\"password\":\"p@ss:w\"}}", f);
    fclose(f);
    fl_config c2;
    fl_config_init(&c2);
    char err[200] = "";
    CHECK_INT(fl_config_load(&c2, path, err, sizeof err), 0);
    CHECK_INT(fl_config_os(&c2), FL_OS_ANDROID);
    CHECK_INT(c2.vpn_mode, FL_MODE_PROXY);
    CHECK_INT(c2.proxy_port, 7890);
    CHECK_INT(c2.proxy_direct, 1);
    fl_upstream up;
    CHECK_INT(fl_upstream_parse(c2.upstream_proxy, &up, err, sizeof err), 0);
    CHECK_INT(up.scheme, FL_UP_SOCKS5);
    CHECK_STR(up.host, "127.0.0.1");
    CHECK_INT(up.port, 10808);
    CHECK_STR(up.user, "u s");
    CHECK_STR(up.pass, "p@ss:w");
    fl_config_ensure_device(&c2);
    CHECK_STR(c2.device_name, "Pixel 4");
    CHECK_INT(fl_config_save(&c2, err, sizeof err), 0);
    fl_config c3;
    fl_config_init(&c3);
    CHECK_INT(fl_config_load(&c3, path, err, sizeof err), 0);
    CHECK_INT(c3.vpn_mode, FL_MODE_PROXY);
    CHECK_STR(c3.upstream_proxy, c2.upstream_proxy);
    CHECK_STR(c3.device_name_os, "android");
    fl_config_free(&c3);
    fl_config_free(&c2);
    unlink(path);
    rmdir(dir);

    fl_login_free(&l);
    fl_client_free(&c);
    fl_config_free(&cfg);
    mock_free(&m);
}

/* ================================================================ upstream proxies */

static int listen_any(int *port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    bind(fd, (struct sockaddr *)&a, sizeof a);
    listen(fd, 8);
    socklen_t l = sizeof a;
    getsockname(fd, (struct sockaddr *)&a, &l);
    *port = ntohs(a.sin_port);
    return fd;
}

static int rd_exact(int fd, void *p, size_t n) {
    uint8_t *b = p;
    while (n) {
        ssize_t r = recv(fd, b, n, 0);
        if (r <= 0) return -1;
        b += r;
        n -= (size_t)r;
    }
    return 0;
}

/* mock SOCKS5 proxy: one connection; records the request; then echoes
 * (uppercased) until EOF. mode: 0 no-auth, 1 user/pass required, 2 refuse CONNECT */
typedef struct mock_socks {
    int lfd, mode;
    pthread_t th;
    char got_host[256];
    int got_port, got_atyp;
    char got_user[64], got_pass[64];
    int ok;
} mock_socks;

static void *socks_srv(void *arg) {
    mock_socks *s = arg;
    int fd = accept(s->lfd, NULL, NULL);
    if (fd < 0) return NULL;
    uint8_t h[2], meth[16];
    if (rd_exact(fd, h, 2) || rd_exact(fd, meth, h[1])) goto out;
    int want_auth = s->mode == 1;
    uint8_t sel[2] = { 5, (uint8_t)(want_auth ? 2 : 0) };
    send(fd, sel, 2, 0);
    if (want_auth) {
        uint8_t v, ul, pl;
        if (rd_exact(fd, &v, 1) || rd_exact(fd, &ul, 1) || rd_exact(fd, s->got_user, ul)) goto out;
        if (rd_exact(fd, &pl, 1) || rd_exact(fd, s->got_pass, pl)) goto out;
        uint8_t ar[2] = { 1, (uint8_t)(!strcmp(s->got_user, "alice") && !strcmp(s->got_pass, "pw") ? 0 : 1) };
        send(fd, ar, 2, 0);
        if (ar[1]) goto out;
    }
    uint8_t rq[4];
    if (rd_exact(fd, rq, 4)) goto out;
    s->got_atyp = rq[3];
    if (rq[3] == 3) {
        uint8_t l;
        if (rd_exact(fd, &l, 1) || rd_exact(fd, s->got_host, l)) goto out;
        s->got_host[l] = 0;
    } else if (rq[3] == 1) {
        uint8_t a[4];
        if (rd_exact(fd, a, 4)) goto out;
        inet_ntop(AF_INET, a, s->got_host, sizeof s->got_host);
    }
    uint8_t pt[2];
    if (rd_exact(fd, pt, 2)) goto out;
    s->got_port = pt[0] << 8 | pt[1];
    uint8_t rep[10] = { 5, (uint8_t)(s->mode == 2 ? 5 : 0), 0, 1, 127, 0, 0, 1, 0x12, 0x34 };
    send(fd, rep, 10, 0);
    if (s->mode == 2) goto out;
    s->ok = 1;
    uint8_t buf[4096];
    ssize_t n;
    while ((n = recv(fd, buf, sizeof buf, 0)) > 0) {
        for (ssize_t i = 0; i < n; i++) if (buf[i] >= 'a' && buf[i] <= 'z') buf[i] = (uint8_t)(buf[i] - 32);
        send(fd, buf, (size_t)n, 0);
    }
out:
    close(fd);
    return NULL;
}

typedef struct mock_httpp {
    int lfd, refuse;
    pthread_t th;
    char line[512];
    char auth[256];
} mock_httpp;

static void *httpp_srv(void *arg) {
    mock_httpp *s = arg;
    int fd = accept(s->lfd, NULL, NULL);
    if (fd < 0) return NULL;
    char head[2048];
    size_t n = 0;
    while (n < sizeof head - 1 && recv(fd, head + n, 1, 0) == 1) {
        n++;
        if (n >= 4 && !memcmp(head + n - 4, "\r\n\r\n", 4)) break;
    }
    head[n] = 0;
    char *e = strstr(head, "\r\n");
    if (e) { memcpy(s->line, head, (size_t)(e - head)); s->line[e - head] = 0; }
    char *a = strstr(head, "Proxy-Authorization: ");
    if (a) { char *ae = strstr(a, "\r\n"); size_t l = (size_t)(ae - a - 21); memcpy(s->auth, a + 21, l); s->auth[l] = 0; }
    if (s->refuse) {
        const char *r = "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
        send(fd, r, strlen(r), 0);
    } else {
        const char *r = "HTTP/1.1 200 Connection established\r\nX-Junk: 1\r\n\r\nEARLY";
        send(fd, r, strlen(r), 0);
        uint8_t buf[1024];
        ssize_t k;
        while ((k = recv(fd, buf, sizeof buf, 0)) > 0) send(fd, buf, (size_t)k, 0);
    }
    close(fd);
    return NULL;
}

void suite_upstream(void) {
    fl_upstream u;
    char err[200];
    /* parsing */
    CHECK_INT(fl_upstream_parse(NULL, &u, err, sizeof err), 0);
    CHECK_INT(u.scheme, FL_UP_NONE);
    CHECK_INT(fl_upstream_parse("  ", &u, err, sizeof err), 0);
    CHECK_INT(u.scheme, FL_UP_NONE);
    CHECK_INT(fl_upstream_parse("socks5://127.0.0.1:10808", &u, err, sizeof err), 0);
    CHECK_INT(u.scheme, FL_UP_SOCKS5);
    CHECK_STR(u.host, "127.0.0.1");
    CHECK_INT(u.port, 10808);
    CHECK_STR(u.user, "");
    CHECK_INT(fl_upstream_parse("SOCKS5H://a%3Ab:c%2Fd@[::1]:1081/", &u, err, sizeof err), 0);
    CHECK_STR(u.user, "a:b");
    CHECK_STR(u.pass, "c/d");
    CHECK_STR(u.host, "::1");
    CHECK_INT(u.port, 1081);
    char cu[128];
    fl_upstream_curl_url(&u, cu, sizeof cu);
    CHECK_STR(cu, "socks5h://[::1]:1081");
    CHECK_INT(fl_upstream_parse("http://proxy:3128", &u, err, sizeof err), 0);
    CHECK_INT(u.scheme, FL_UP_HTTP);
    CHECK_INT(fl_upstream_parse("http://proxy", &u, err, sizeof err), 0);
    CHECK_INT(u.port, 8080);
    CHECK_INT(fl_upstream_parse("https://proxy:443", &u, err, sizeof err), -1);
    CHECK_INT(fl_upstream_parse("127.0.0.1:1080", &u, err, sizeof err), -1);
    CHECK_INT(fl_upstream_parse("socks5://h:0", &u, err, sizeof err), -1);
    CHECK_INT(fl_upstream_parse("socks5://h:99999", &u, err, sizeof err), -1);
    CHECK_INT(fl_upstream_parse("socks5://:1080", &u, err, sizeof err), -1);
    CHECK_INT(fl_upstream_parse("socks5://u:%zz@h:1", &u, err, sizeof err), -1);

    /* SOCKS5 CONNECT with a domain target, no auth, then data both ways */
    mock_socks s;
    memset(&s, 0, sizeof s);
    int port;
    s.lfd = listen_any(&port);
    pthread_create(&s.th, NULL, socks_srv, &s);
    char url[128];
    snprintf(url, sizeof url, "socks5://127.0.0.1:%d", port);
    fl_upstream_parse(url, &u, err, sizeof err);
    int fd = fl_upstream_dial(&u, "gw.corp.example", 8443, 3000, err, sizeof err);
    if (fd < 0) fprintf(stderr, "dial: %s\n", err);
    CHECK(fd >= 0);
    if (fd >= 0) {
        send(fd, "wg-frame", 8, 0);
        char back[16] = "";
        CHECK_INT(rd_exact(fd, back, 8), 0);
        CHECK(!memcmp(back, "WG-FRAME", 8));
        close(fd);
    }
    pthread_join(s.th, NULL);
    close(s.lfd);
    CHECK_STR(s.got_host, "gw.corp.example");
    CHECK_INT(s.got_atyp, 3);
    CHECK_INT(s.got_port, 8443);

    /* username/password (RFC 1929) and an IPv4 target */
    memset(&s, 0, sizeof s);
    s.mode = 1;
    s.lfd = listen_any(&port);
    pthread_create(&s.th, NULL, socks_srv, &s);
    snprintf(url, sizeof url, "socks5://alice:pw@127.0.0.1:%d", port);
    fl_upstream_parse(url, &u, err, sizeof err);
    fd = fl_upstream_dial(&u, "203.0.113.9", 443, 3000, err, sizeof err);
    CHECK(fd >= 0);
    if (fd >= 0) close(fd);
    pthread_join(s.th, NULL);
    close(s.lfd);
    CHECK_STR(s.got_user, "alice");
    CHECK_STR(s.got_pass, "pw");
    CHECK_INT(s.got_atyp, 1);
    CHECK_STR(s.got_host, "203.0.113.9");

    /* wrong password / refused CONNECT give clear errors */
    memset(&s, 0, sizeof s);
    s.mode = 1;
    s.lfd = listen_any(&port);
    pthread_create(&s.th, NULL, socks_srv, &s);
    snprintf(url, sizeof url, "socks5://alice:bad@127.0.0.1:%d", port);
    fl_upstream_parse(url, &u, err, sizeof err);
    CHECK_INT(fl_upstream_dial(&u, "x.test", 1, 3000, err, sizeof err), -1);
    CHECK(strstr(err, "authentication failed") != NULL);
    pthread_join(s.th, NULL);
    close(s.lfd);
    memset(&s, 0, sizeof s);
    s.mode = 2;
    s.lfd = listen_any(&port);
    pthread_create(&s.th, NULL, socks_srv, &s);
    snprintf(url, sizeof url, "socks5://127.0.0.1:%d", port);
    fl_upstream_parse(url, &u, err, sizeof err);
    CHECK_INT(fl_upstream_dial(&u, "x.test", 1, 3000, err, sizeof err), -1);
    CHECK(strstr(err, "connection refused") != NULL);
    pthread_join(s.th, NULL);
    close(s.lfd);

    /* proxy not listening */
    int dead = listen_any(&port);
    close(dead);
    snprintf(url, sizeof url, "socks5://127.0.0.1:%d", port);
    fl_upstream_parse(url, &u, err, sizeof err);
    CHECK_INT(fl_upstream_dial(&u, "x.test", 1, 2000, err, sizeof err), -1);
    CHECK(strstr(err, "upstream proxy unreachable") != NULL);

    /* HTTP CONNECT with Basic auth; bytes after the head are not swallowed */
    mock_httpp h;
    memset(&h, 0, sizeof h);
    h.lfd = listen_any(&port);
    pthread_create(&h.th, NULL, httpp_srv, &h);
    snprintf(url, sizeof url, "http://bob:secret@127.0.0.1:%d", port);
    fl_upstream_parse(url, &u, err, sizeof err);
    fd = fl_upstream_dial(&u, "10.1.2.3", 51820, 3000, err, sizeof err);
    CHECK(fd >= 0);
    if (fd >= 0) {
        char early[6] = "";
        CHECK_INT(rd_exact(fd, early, 5), 0);
        CHECK(!memcmp(early, "EARLY", 5));
        close(fd);
    }
    pthread_join(h.th, NULL);
    close(h.lfd);
    CHECK_STR(h.line, "CONNECT 10.1.2.3:51820 HTTP/1.1");
    CHECK_STR(h.auth, "Basic Ym9iOnNlY3JldA==");   /* base64("bob:secret") */
    memset(&h, 0, sizeof h);
    h.refuse = 1;
    h.lfd = listen_any(&port);
    pthread_create(&h.th, NULL, httpp_srv, &h);
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    fl_upstream_parse(url, &u, err, sizeof err);
    CHECK_INT(fl_upstream_dial(&u, "10.1.2.3", 1, 3000, err, sizeof err), -1);
    CHECK(strstr(err, "407") != NULL);
    pthread_join(h.th, NULL);
    close(h.lfd);

    /* WireGuard-over-TCP transport through the SOCKS5 proxy: framing intact */
    memset(&s, 0, sizeof s);
    s.lfd = listen_any(&port);
    pthread_create(&s.th, NULL, socks_srv, &s);
    snprintf(url, sizeof url, "socks5://127.0.0.1:%d", port);
    fl_upstream_parse(url, &u, err, sizeof err);
    fl_wg_transport *t = fl_wg_tcp_open_via("node.corp.example", 51820, &u, err, sizeof err);
    CHECK(t != NULL);
    if (t) {
        CHECK_STR(t->kind, "tcp+proxy");
        uint8_t msg[] = "handshake-init";
        CHECK_INT(t->send(t, msg, sizeof msg - 1), 0);
        uint8_t got[64];
        long n = 0;
        long long end = mono() + 3000;
        while (n == 0 && mono() < end) {
            struct pollfd pf = { t->pollfd(t), POLLIN, 0 };
            poll(&pf, 1, 100);
            n = t->recv(t, got, sizeof got);
        }
        CHECK_INT(n, (long)(sizeof msg - 1));
        CHECK(n > 0 && !memcmp(got, "HANDSHAKE-INIT", 14));
        fl_wg_transport_destroy(t);
    }
    pthread_join(s.th, NULL);
    close(s.lfd);
    CHECK_STR(s.got_host, "node.corp.example");   /* resolved by the proxy, not locally */
    CHECK_INT(s.got_port, 51820);
    fl_upstream_wipe(&u);
}

/* ================================================================ fake remote TCP server */

#define SRV_IP  0x0a010203u   /* 10.1.2.3 */
#define CLI_IP  0x0ac80005u   /* 10.200.0.5 */
#define DNS_IP  0x0a000035u   /* 10.0.0.53 */
#define DNS_ANSWER 0x0a010203u

typedef void (*pkt_out_fn)(void *u, const uint8_t *p, size_t n);

static size_t build_ip(uint32_t src, uint32_t dst, uint8_t proto, const uint8_t *l4, size_t l4len, uint8_t *out) {
    out[0] = 0x45; out[1] = 0;
    out[2] = (uint8_t)((20 + l4len) >> 8); out[3] = (uint8_t)(20 + l4len);
    out[4] = out[5] = 0; out[6] = 0x40; out[7] = 0; out[8] = 64; out[9] = proto; out[10] = out[11] = 0;
    for (int i = 0; i < 4; i++) { out[12 + i] = (uint8_t)(src >> (24 - 8 * i)); out[16 + i] = (uint8_t)(dst >> (24 - 8 * i)); }
    uint16_t c = fl_inet_checksum(out, 20, 0);
    out[10] = (uint8_t)(c >> 8); out[11] = (uint8_t)c;
    memcpy(out + 20, l4, l4len);
    return 20 + l4len;
}

static size_t build_tcp(uint32_t src, uint32_t dst, uint16_t sp, uint16_t dp, uint32_t seq, uint32_t ack, uint8_t fl,
                        const uint8_t *d, size_t dl, int mss, uint8_t *out) {
    uint8_t seg[2048];
    size_t hl = mss ? 24 : 20;
    memset(seg, 0, hl);
    seg[0] = (uint8_t)(sp >> 8); seg[1] = (uint8_t)sp; seg[2] = (uint8_t)(dp >> 8); seg[3] = (uint8_t)dp;
    for (int i = 0; i < 4; i++) { seg[4 + i] = (uint8_t)(seq >> (24 - 8 * i)); seg[8 + i] = (uint8_t)(ack >> (24 - 8 * i)); }
    seg[12] = (uint8_t)((hl / 4) << 4);
    seg[13] = fl;
    seg[14] = 0xff; seg[15] = 0xff;
    if (mss) { seg[20] = 2; seg[21] = 4; seg[22] = (uint8_t)(mss >> 8); seg[23] = (uint8_t)mss; }
    memcpy(seg + hl, d, dl);
    uint16_t c = fl_l4_checksum(src, dst, 6, seg, hl + dl);
    seg[16] = (uint8_t)(c >> 8); seg[17] = (uint8_t)c;
    return build_ip(src, dst, 6, seg, hl + dl, out);
}


static size_t build_ip6(const uint8_t src[16], const uint8_t dst[16], uint8_t proto,
                        const uint8_t *l4, size_t l4len, uint8_t *out) {
    memset(out, 0, 40);
    out[0] = 0x60;
    out[4] = (uint8_t)(l4len >> 8); out[5] = (uint8_t)l4len;
    out[6] = proto; out[7] = 64;
    memcpy(out + 8, src, 16);
    memcpy(out + 24, dst, 16);
    memcpy(out + 40, l4, l4len);
    return 40 + l4len;
}

static size_t build_tcp_opts(uint32_t src, uint32_t dst, uint16_t sp, uint16_t dp, uint32_t seq, uint32_t ack,
                             uint8_t fl, const uint8_t *d, size_t dl, const uint8_t *opts, size_t olen,
                             uint16_t win, uint8_t *out) {
    uint8_t seg[2048];
    size_t hl = 20 + olen;
    memset(seg, 0, hl);
    seg[0] = (uint8_t)(sp >> 8); seg[1] = (uint8_t)sp; seg[2] = (uint8_t)(dp >> 8); seg[3] = (uint8_t)dp;
    for (int i = 0; i < 4; i++) { seg[4 + i] = (uint8_t)(seq >> (24 - 8 * i)); seg[8 + i] = (uint8_t)(ack >> (24 - 8 * i)); }
    seg[12] = (uint8_t)((hl / 4) << 4);
    seg[13] = fl;
    seg[14] = (uint8_t)(win >> 8); seg[15] = (uint8_t)win;
    memcpy(seg + 20, opts, olen);
    memcpy(seg + hl, d, dl);
    uint16_t c = fl_l4_checksum(src, dst, 6, seg, hl + dl);
    seg[16] = (uint8_t)(c >> 8); seg[17] = (uint8_t)c;
    return build_ip(src, dst, 6, seg, hl + dl, out);
}

static size_t build_tcp6(const uint8_t src[16], const uint8_t dst[16], uint16_t sp, uint16_t dp,
                         uint32_t seq, uint32_t ack, uint8_t fl, const uint8_t *d, size_t dl,
                         const uint8_t *opts, size_t olen, uint8_t *out) {
    uint8_t seg[2048];
    size_t hl = 20 + olen;
    memset(seg, 0, hl);
    seg[0] = (uint8_t)(sp >> 8); seg[1] = (uint8_t)sp; seg[2] = (uint8_t)(dp >> 8); seg[3] = (uint8_t)dp;
    for (int i = 0; i < 4; i++) { seg[4 + i] = (uint8_t)(seq >> (24 - 8 * i)); seg[8 + i] = (uint8_t)(ack >> (24 - 8 * i)); }
    seg[12] = (uint8_t)((hl / 4) << 4);
    seg[13] = fl;
    seg[14] = 0xff; seg[15] = 0xff;
    memcpy(seg + 20, opts, olen);
    memcpy(seg + hl, d, dl);
    uint16_t c = fl_l4_checksum6(src, dst, 6, seg, hl + dl);
    seg[16] = (uint8_t)(c >> 8); seg[17] = (uint8_t)c;
    return build_ip6(src, dst, 6, seg, hl + dl, out);
}

static size_t build_udp4(uint32_t src, uint32_t dst, uint16_t sp, uint16_t dp,
                         const uint8_t *d, size_t dl, uint8_t *out) {
    uint8_t seg[2048];
    seg[0] = (uint8_t)(sp >> 8); seg[1] = (uint8_t)sp; seg[2] = (uint8_t)(dp >> 8); seg[3] = (uint8_t)dp;
    seg[4] = (uint8_t)((dl + 8) >> 8); seg[5] = (uint8_t)(dl + 8); seg[6] = seg[7] = 0;
    memcpy(seg + 8, d, dl);
    uint16_t c = fl_l4_checksum(src, dst, 17, seg, dl + 8);
    seg[6] = (uint8_t)(c >> 8); seg[7] = (uint8_t)c;
    return build_ip(src, dst, 17, seg, dl + 8, out);
}

static size_t build_udp6(const uint8_t src[16], const uint8_t dst[16], uint16_t sp, uint16_t dp,
                         const uint8_t *d, size_t dl, uint8_t *out) {
    uint8_t seg[2048];
    seg[0] = (uint8_t)(sp >> 8); seg[1] = (uint8_t)sp; seg[2] = (uint8_t)(dp >> 8); seg[3] = (uint8_t)dp;
    seg[4] = (uint8_t)((dl + 8) >> 8); seg[5] = (uint8_t)(dl + 8); seg[6] = seg[7] = 0;
    memcpy(seg + 8, d, dl);
    uint16_t c = fl_l4_checksum6(src, dst, 17, seg, dl + 8);
    seg[6] = (uint8_t)(c >> 8); seg[7] = (uint8_t)c;
    return build_ip6(src, dst, 17, seg, dl + 8, out);
}

/* echo server: uppercases data; one connection per (client port); answers
 * DNS A queries on DNS_IP:53 with DNS_ANSWER */
typedef struct fake_srv {
    struct { uint16_t cport; uint32_t srv_next, cli_next; int used; } c[16];
    int syns, data_bytes, fins, dns_q;
    int drop_next_data;          /* drop (do not ack) the next data segment */
} fake_srv;

static uint32_t g32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

static void fake_input6(fake_srv *s, const uint8_t *p, size_t n, pkt_out_fn out, void *u);

static void fake_input(fake_srv *s, const uint8_t *p, size_t n, pkt_out_fn out, void *u) {
    if (n >= 40 && (p[0] >> 4) == 6) { fake_input6(s, p, n, out, u); return; }
    if (n < 20 || (p[0] >> 4) != 4) return;
    size_t ihl = (size_t)(p[0] & 15) * 4;
    uint32_t src = g32(p + 12), dst = g32(p + 16);
    const uint8_t *l4 = p + ihl;
    size_t l4len = (size_t)(p[2] << 8 | p[3]) - ihl;
    uint8_t pkt[2048];
    if (p[9] == 17) {
        uint16_t sport = (uint16_t)(l4[0] << 8 | l4[1]);
        uint16_t dport = (uint16_t)(l4[2] << 8 | l4[3]);
        if (dport != 53) {   /* UDP echo, uppercased */
            uint8_t up[2048];
            size_t dl = l4len - 8;
            for (size_t i = 0; i < dl; i++) {
                uint8_t ch = l4[8 + i];
                up[i] = (ch >= 'a' && ch <= 'z') ? (uint8_t)(ch - 32) : ch;
            }
            out(u, pkt, build_udp4(dst, src, dport, sport, up, dl, pkt));
            return;
        }
        /* DNS */
        const uint8_t *q = l4 + 8;
        size_t ql = l4len - 8;
        s->dns_q++;
        uint8_t r[600];
        memcpy(r, q, ql);
        r[2] = 0x81; r[3] = 0x80; r[6] = 0; r[7] = 1;
        size_t k = ql;
        uint8_t ans[16] = { 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4,
                            (uint8_t)(DNS_ANSWER >> 24), (uint8_t)(DNS_ANSWER >> 16), (uint8_t)(DNS_ANSWER >> 8),
                            (uint8_t)DNS_ANSWER };
        memcpy(r + k, ans, 16);
        k += 16;
        uint8_t udp[700];
        udp[0] = 0; udp[1] = 53; udp[2] = (uint8_t)(sport >> 8); udp[3] = (uint8_t)sport;
        udp[4] = (uint8_t)((k + 8) >> 8); udp[5] = (uint8_t)(k + 8); udp[6] = udp[7] = 0;
        memcpy(udp + 8, r, k);
        uint16_t c = fl_l4_checksum(dst, src, 17, udp, k + 8);
        udp[6] = (uint8_t)(c >> 8); udp[7] = (uint8_t)c;
        out(u, pkt, build_ip(dst, src, 17, udp, k + 8, pkt));
        return;
    }
    if (p[9] != 6) return;
    uint16_t cport = (uint16_t)(l4[0] << 8 | l4[1]), sport = (uint16_t)(l4[2] << 8 | l4[3]);
    uint32_t seq = g32(l4 + 4);
    uint8_t fl = l4[13];
    size_t hl = (size_t)(l4[12] >> 4) * 4;
    size_t dl = l4len - hl;
    int ci = -1;
    for (int i = 0; i < 16; i++) if (s->c[i].used && s->c[i].cport == cport) ci = i;
    if (fl & 0x02) {
        if (ci < 0) for (int i = 0; i < 16; i++) if (!s->c[i].used) { ci = i; break; }
        if (ci < 0) return;
        s->c[ci].used = 1;
        s->c[ci].cport = cport;
        s->c[ci].srv_next = 5000;
        s->c[ci].cli_next = seq + 1;
        s->syns++;
        out(u, pkt, build_tcp(dst, src, sport, cport, 5000, seq + 1, 0x12, NULL, 0, 1300, pkt));
        s->c[ci].srv_next = 5001;
        return;
    }
    if (ci < 0 || (fl & 0x04)) return;
    if (dl) {
        if (s->drop_next_data) { s->drop_next_data = 0; return; }
        if (seq != s->c[ci].cli_next) {
            out(u, pkt, build_tcp(dst, src, sport, cport, s->c[ci].srv_next, s->c[ci].cli_next, 0x10, NULL, 0, 0, pkt));
            return;
        }
        uint8_t up[2048];
        for (size_t i = 0; i < dl; i++) {
            uint8_t ch = l4[hl + i];
            up[i] = (ch >= 'a' && ch <= 'z') ? (uint8_t)(ch - 32) : ch;
        }
        s->c[ci].cli_next += (uint32_t)dl;
        s->data_bytes += (int)dl;
        out(u, pkt, build_tcp(dst, src, sport, cport, s->c[ci].srv_next, s->c[ci].cli_next, 0x18, up, dl, 0, pkt));
        s->c[ci].srv_next += (uint32_t)dl;
    }
    if (fl & 0x01) {
        s->c[ci].cli_next += 1;
        s->fins++;
        out(u, pkt, build_tcp(dst, src, sport, cport, s->c[ci].srv_next, s->c[ci].cli_next, 0x11, NULL, 0, 0, pkt));
        s->c[ci].srv_next += 1;
    }
}


/* IPv6 echo server: same behaviour as fake_input, for fd00:: targets */
static void fake_input6(fake_srv *s, const uint8_t *p, size_t n, pkt_out_fn out, void *u) {
    size_t plen = (size_t)(p[4] << 8 | p[5]);
    if (40 + plen > n) return;
    const uint8_t *src = p + 8, *dst = p + 24;
    const uint8_t *l4 = p + 40;
    size_t l4len = plen;
    uint8_t pkt[2048];
    if (p[6] == 17) {
        uint16_t sport = (uint16_t)(l4[0] << 8 | l4[1]);
        uint16_t dport = (uint16_t)(l4[2] << 8 | l4[3]);
        uint8_t up[2048];
        size_t dl = l4len - 8;
        for (size_t i = 0; i < dl; i++) {
            uint8_t ch = l4[8 + i];
            up[i] = (ch >= 'a' && ch <= 'z') ? (uint8_t)(ch - 32) : ch;
        }
        out(u, pkt, build_udp6(dst, src, dport, sport, up, dl, pkt));
        return;
    }
    if (p[6] != 6) return;
    uint16_t cport = (uint16_t)(l4[0] << 8 | l4[1]), sport = (uint16_t)(l4[2] << 8 | l4[3]);
    uint32_t seq = g32(l4 + 4);
    uint8_t fl = l4[13];
    size_t hl = (size_t)(l4[12] >> 4) * 4;
    size_t dl = l4len - hl;
    int ci = -1;
    for (int i = 0; i < 16; i++) if (s->c[i].used && s->c[i].cport == cport) ci = i;
    if (fl & 0x02) {
        if (ci < 0) for (int i = 0; i < 16; i++) if (!s->c[i].used) { ci = i; break; }
        if (ci < 0) return;
        s->c[ci].used = 1;
        s->c[ci].cport = cport;
        s->c[ci].cli_next = seq + 1;
        s->syns++;
        static const uint8_t opts[12] = {2,4,0x05,0x14, 3,3,2, 4,2, 1,1,1};
        out(u, pkt, build_tcp6(dst, src, sport, cport, 5000, seq + 1, 0x12, NULL, 0, opts, 12, pkt));
        s->c[ci].srv_next = 5001;
        return;
    }
    if (ci < 0 || (fl & 0x04)) return;
    if (dl) {
        if (seq != s->c[ci].cli_next) {
            out(u, pkt, build_tcp6(dst, src, sport, cport, s->c[ci].srv_next, s->c[ci].cli_next, 0x10, NULL, 0, NULL, 0, pkt));
            return;
        }
        uint8_t up[2048];
        for (size_t i = 0; i < dl; i++) {
            uint8_t ch = l4[hl + i];
            up[i] = (ch >= 'a' && ch <= 'z') ? (uint8_t)(ch - 32) : ch;
        }
        s->c[ci].cli_next += (uint32_t)dl;
        s->data_bytes += (int)dl;
        out(u, pkt, build_tcp6(dst, src, sport, cport, s->c[ci].srv_next, s->c[ci].cli_next, 0x18, up, dl, NULL, 0, pkt));
        s->c[ci].srv_next += (uint32_t)dl;
    }
    if (fl & 0x01) {
        s->c[ci].cli_next += 1;
        s->fins++;
        out(u, pkt, build_tcp6(dst, src, sport, cport, s->c[ci].srv_next, s->c[ci].cli_next, 0x11, NULL, 0, NULL, 0, pkt));
        s->c[ci].srv_next += 1;
    }
}

/* ================================================================ netstack */

typedef struct pktq { uint8_t p[64][2048]; size_t n[64]; int count; } pktq;

static void q_out(void *u, const uint8_t *p, size_t n) {
    pktq *q = u;
    if (q->count < 64 && n <= 2048) { memcpy(q->p[q->count], p, n); q->n[q->count] = n; q->count++; }
}

/* deliver everything the stack emitted to the fake server, and its answers back */
static void shuttle(fl_ns *ns, pktq *out, fake_srv *srv, long long now) {
    for (int round = 0; round < 8 && out->count; round++) {
        pktq *cur = calloc(1, sizeof *cur);
        memcpy(cur, out, sizeof *cur);
        out->count = 0;
        pktq *ans = calloc(1, sizeof *ans);
        for (int i = 0; i < cur->count; i++) fake_input(srv, cur->p[i], cur->n[i], q_out, ans);
        for (int i = 0; i < ans->count; i++) fl_ns_input(ns, ans->p[i], ans->n[i], now);
        free(cur);
        free(ans);
    }
}


typedef struct udp_cap {
    int count, v6;
    uint16_t lport, sport;
    uint32_t src;
    uint8_t src6[16];
    uint8_t data[4096];
    size_t len;
} udp_cap;
static void cap_udp(void *u, uint16_t lport, uint32_t src, uint16_t sport, const uint8_t *d, size_t n) {
    udp_cap *c = u;
    c->count++; c->v6 = 0; c->lport = lport; c->src = src; c->sport = sport;
    c->len = n < sizeof c->data ? n : sizeof c->data;
    memcpy(c->data, d, c->len);
}
static void cap_udp6(void *u, uint16_t lport, const uint8_t src[16], uint16_t sport, const uint8_t *d, size_t n) {
    udp_cap *c = u;
    c->count++; c->v6 = 1; c->lport = lport; c->sport = sport;
    memcpy(c->src6, src, 16);
    c->len = n < sizeof c->data ? n : sizeof c->data;
    memcpy(c->data, d, c->len);
}

void suite_netstack(void) {
    /* checksum: RFC 1071 example */
    const uint8_t ex[8] = { 0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7 };
    CHECK_INT(fl_inet_checksum(ex, 8, 0), (uint16_t)~0xddf2);
    CHECK(fl_ipv4_in_cidr(0x0a010203, "10.0.0.0/8"));
    CHECK(!fl_ipv4_in_cidr(0x0b010203, "10.0.0.0/8"));
    CHECK(fl_ipv4_in_cidr(0x0a010203, "10.1.2.3"));
    CHECK(fl_ipv4_in_cidr(0xc0a80101, "192.168.0.0/255.255.0.0"));
    CHECK(fl_ipv4_in_cidr(0x01020304, "0.0.0.0/0"));
    CHECK(!fl_ipv4_in_cidr(0x01020304, "garbage"));

    /* DNS helpers */
    uint8_t q[300];
    int ql = fl_dns_build_a_query(0x1234, "intranet.corp.example", q, sizeof q);
    CHECK_INT(ql, 12 + 23 + 4);
    uint8_t qbad[300];
    CHECK_INT(fl_dns_build_a_query(1, "bad..name", qbad, sizeof qbad), -1);
    uint8_t r[400];
    memcpy(r, q, (size_t)ql);
    r[2] = 0x81; r[3] = 0x80; r[7] = 1;
    uint8_t ans[16] = { 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 9, 8, 7 };
    memcpy(r + ql, ans, 16);
    uint32_t ip = 0;
    CHECK_INT(fl_dns_parse_a_answer(r, (size_t)ql + 16, 0x1234, &ip), 0);
    CHECK_INT(ip, 0x0a090807);
    CHECK_INT(fl_dns_parse_a_answer(r, (size_t)ql + 16, 0x9999, &ip), -1);
    r[3] = 0x83;   /* NXDOMAIN */
    CHECK_INT(fl_dns_parse_a_answer(r, (size_t)ql + 16, 0x1234, &ip), -1);

    /* routing decision */
    fl_proxy_cfg pc;
    memset(&pc, 0, sizeof pc);
    fl_strlist_add(&pc.routes4, "10.0.0.0/8");
    fl_strlist_add(&pc.vpn_dns, "172.16.0.53");
    pc.direct = 1;
    CHECK_INT(fl_proxy_route_tunnel(&pc, 0x0a010203), 1);
    CHECK_INT(fl_proxy_route_tunnel(&pc, 0xac100035), 1);
    CHECK_INT(fl_proxy_route_tunnel(&pc, 0x08080808), 0);
    pc.direct = 0;
    CHECK_INT(fl_proxy_route_tunnel(&pc, 0x08080808), 1);
    pc.direct = 1;
    pc.full = 1;
    CHECK_INT(fl_proxy_route_tunnel(&pc, 0x08080808), 1);
    fl_proxy_cfg_free(&pc);

    /* TCP: handshake, data both ways, retransmission, close */
    pktq *out = calloc(1, sizeof *out);
    fake_srv srv;
    memset(&srv, 0, sizeof srv);
    fl_ns *ns = fl_ns_new(CLI_IP, 1400, q_out, out);
    long long now = 1000;
    fl_ns_tcp *t = fl_ns_tcp_connect(ns, SRV_IP, 80, now);
    CHECK(t != NULL);
    CHECK_INT(out->count, 1);                       /* SYN */
    CHECK_INT(out->p[0][9], 6);
    CHECK_INT(out->p[0][20 + 13], 0x02);
    CHECK_INT(fl_ns_tcp_get_state(t), FL_TCP_SYN_SENT);
    /* data queued before the handshake completes is sent after it */
    CHECK_INT(fl_ns_tcp_write(t, (const uint8_t *)"early ", 6, now), 6);
    shuttle(ns, out, &srv, now);
    CHECK_INT(fl_ns_tcp_connected(t), 1);
    CHECK_INT(fl_ns_tcp_get_state(t), FL_TCP_ESTABLISHED);
    CHECK_INT(srv.syns, 1);
    CHECK_INT(fl_ns_tcp_write(t, (const uint8_t *)"hello", 5, now), 5);
    shuttle(ns, out, &srv, now);
    uint8_t buf[256];
    size_t n = fl_ns_tcp_read(t, buf, sizeof buf, now);
    CHECK_INT(n, 11);
    CHECK(!memcmp(buf, "EARLY HELLO", 11));
    CHECK_INT(fl_ns_tcp_unacked(t), 0);

    /* a lost segment is retransmitted after the RTO */
    srv.drop_next_data = 1;
    fl_ns_tcp_write(t, (const uint8_t *)"lost", 4, now);
    shuttle(ns, out, &srv, now);
    CHECK_INT(fl_ns_tcp_readable(t), 0);
    CHECK_INT(fl_ns_tcp_unacked(t), 4);
    long long dl = fl_ns_next_deadline(ns);
    CHECK(dl > now);
    now = dl + 1;
    fl_ns_tick(ns, now);
    CHECK(out->count >= 1);
    shuttle(ns, out, &srv, now);
    n = fl_ns_tcp_read(t, buf, sizeof buf, now);
    CHECK_INT(n, 4);
    CHECK(!memcmp(buf, "LOST", 4));
    fl_ns_stats st;
    fl_ns_stats_get(ns, &st);
    CHECK(st.retransmits >= 1);

    /* a bigger write is segmented by the MSS and delivered in order */
    static uint8_t big[20000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)('a' + i % 26);
    CHECK_INT(fl_ns_tcp_write(t, big, sizeof big, now), sizeof big);
    size_t got = 0;
    for (int k = 0; k < 40 && got < sizeof big; k++) {
        shuttle(ns, out, &srv, now);
        while ((n = fl_ns_tcp_read(t, buf, sizeof buf, now)) > 0) {
            for (size_t i = 0; i < n; i++) CHECK(buf[i] == (uint8_t)('A' + (got + i) % 26));
            got += n;
        }
        fl_ns_tick(ns, now);
    }
    CHECK_INT(got, sizeof big);

    /* close: our FIN, their FIN */
    fl_ns_tcp_shutdown(t, now);
    shuttle(ns, out, &srv, now);
    CHECK_INT(srv.fins, 1);
    CHECK_INT(fl_ns_tcp_eof(t), 1);
    CHECK_INT(fl_ns_tcp_get_state(t), FL_TCP_TIME_WAIT);
    fl_ns_tcp_release(t, 1, now);
    fl_ns_tick(ns, now + 3000);
    fl_ns_stats_get(ns, &st);
    CHECK_INT(st.tcp_active, 0);

    /* connection refused (RST|ACK to our SYN) */
    t = fl_ns_tcp_connect(ns, SRV_IP, 81, now);
    CHECK_INT(out->count, 1);
    uint32_t iss = g32(out->p[0] + 24);
    uint16_t lport = (uint16_t)(out->p[0][20] << 8 | out->p[0][21]);
    out->count = 0;
    uint8_t pk[200];
    size_t pl = build_tcp(SRV_IP, CLI_IP, 81, lport, 0, iss + 1, 0x14, NULL, 0, 0, pk);
    fl_ns_input(ns, pk, pl, now);
    CHECK_INT(fl_ns_tcp_error(t), ECONNREFUSED);
    fl_ns_tcp_release(t, 0, now);

    /* a segment for no connection gets a RST; a bad checksum is dropped */
    pl = build_tcp(SRV_IP, CLI_IP, 80, 1234, 77, 0, 0x02, NULL, 0, 0, pk);
    fl_ns_input(ns, pk, pl, now);
    CHECK_INT(out->count, 1);
    CHECK(out->p[0][20 + 13] & 0x04);
    out->count = 0;
    fl_ns_stats_get(ns, &st);
    uint64_t drops = st.dropped;
    pk[pl - 1] ^= 0xff;
    pk[30] ^= 0x55;
    fl_ns_input(ns, pk, pl, now);
    fl_ns_stats_get(ns, &st);
    CHECK_INT(st.dropped, drops + 1);
    CHECK_INT(out->count, 0);
    /* not addressed to us */
    pl = build_tcp(SRV_IP, 0x0a0a0a0a, 80, 1234, 77, 0, 0x02, NULL, 0, 0, pk);
    fl_ns_input(ns, pk, pl, now);
    CHECK_INT(out->count, 0);

    /* SYN retries give up with ETIMEDOUT */
    t = fl_ns_tcp_connect(ns, SRV_IP, 82, now);
    for (int k = 0; k < 10 && !fl_ns_tcp_error(t); k++) {
        long long d = fl_ns_next_deadline(ns);
        if (d > now) now = d;
        fl_ns_tick(ns, now);
    }
    CHECK_INT(fl_ns_tcp_error(t), ETIMEDOUT);
    fl_ns_tcp_release(t, 0, now);


    /* ---- window scaling + SACK + out-of-order buffering ---- */
    {
        pktq *o2 = calloc(1, sizeof *o2);
        fl_ns *n2 = fl_ns_new(CLI_IP, 1400, q_out, o2);
        CHECK(n2 != NULL);
        fl_ns_tcp *t2 = fl_ns_tcp_connect(n2, SRV_IP, 80, now);
        CHECK(t2 != NULL);
        CHECK_INT(o2->count, 1);
        size_t syn_hl = (size_t)(o2->p[0][20 + 12] >> 4) * 4;
        int has_ws = 0, has_sack = 0;
        for (size_t i = 40; i < 20 + syn_hl; ) {
            uint8_t k = o2->p[0][i];
            if (k == 0) break;
            if (k == 1) { i++; continue; }
            if (k == 3) has_ws = o2->p[0][i + 2] == 2;
            if (k == 4) has_sack = 1;
            i += o2->p[0][i + 1];
        }
        CHECK(has_ws);
        CHECK(has_sack);
        uint16_t lp2 = (uint16_t)(o2->p[0][20] << 8 | o2->p[0][21]);
        uint32_t iss2 = g32(o2->p[0] + 24);
        o2->count = 0;
        /* SYN-ACK: MSS 100, window 100 << 3 = 800, SACK-permitted */
        static const uint8_t sopts[12] = {2,4,0,100, 3,3,3, 4,2, 1,1,1};
        uint8_t pk2[2048];
        size_t pl2 = build_tcp_opts(SRV_IP, CLI_IP, 80, lp2, 5000, iss2 + 1, 0x12, NULL, 0, sopts, 12, 100, pk2);
        fl_ns_input(n2, pk2, pl2, now);
        CHECK(fl_ns_tcp_connected(t2));
        o2->count = 0;
        /* out-of-order data is buffered and SACKed, not dropped */
        pl2 = build_tcp_opts(SRV_IP, CLI_IP, 80, lp2, 5006, iss2 + 1, 0x18,
                             (const uint8_t *)"world", 5, NULL, 0, 100, pk2);
        fl_ns_input(n2, pk2, pl2, now);
        CHECK_INT(fl_ns_tcp_readable(t2), 0);
        CHECK(o2->count >= 1);
        const uint8_t *ackp = o2->p[o2->count - 1];
        size_t ack_hl = (size_t)(ackp[20 + 12] >> 4) * 4;
        int sack_found = 0;
        for (size_t i = 40; i + 1 < 20 + ack_hl; ) {
            uint8_t k = ackp[i];
            if (k == 0) break;
            if (k == 1) { i++; continue; }
            if (k == 5 && ackp[i + 1] >= 10 && g32(ackp + i + 2) == 5006 && g32(ackp + i + 6) == 5011)
                sack_found = 1;
            i += ackp[i + 1];
        }
        CHECK(sack_found);
        CHECK_INT(g32(ackp + 28), 5001);
        pl2 = build_tcp_opts(SRV_IP, CLI_IP, 80, lp2, 5001, iss2 + 1, 0x18,
                             (const uint8_t *)"hello", 5, NULL, 0, 100, pk2);
        fl_ns_input(n2, pk2, pl2, now);
        CHECK_INT(fl_ns_tcp_readable(t2), 10);
        char rb[16] = "";
        CHECK_INT(fl_ns_tcp_read(t2, (uint8_t *)rb, 10, now), 10);
        CHECK(!memcmp(rb, "helloworld", 10));
        /* scaled send window: 400 bytes go out although the raw window
         * field is 100 (100 << 3 = 800 with the negotiated shift) */
        o2->count = 0;
        uint8_t wbuf[400];
        memset(wbuf, 'x', sizeof wbuf);
        CHECK_INT(fl_ns_tcp_write(t2, wbuf, sizeof wbuf, now), 400);
        int sent_bytes = 0;
        for (int i = 0; i < o2->count; i++) sent_bytes += (int)o2->n[i] - 40;
        CHECK_INT(sent_bytes, 400);
        o2->count = 0;
        /* ACK segment 1, SACK segments 3-4, then duplicate ACKs: the
         * retransmission must target the hole (segment 2) only */
        uint8_t so[12] = {1,1,5,10, 0,0,0,0, 0,0,0,0};
        uint32_t sl = iss2 + 1 + 200, sr = iss2 + 1 + 400;
        for (int i = 0; i < 4; i++) { so[4 + i] = (uint8_t)(sl >> (24 - 8 * i)); so[8 + i] = (uint8_t)(sr >> (24 - 8 * i)); }
        pl2 = build_tcp_opts(SRV_IP, CLI_IP, 80, lp2, 5011, iss2 + 1 + 100, 0x10, NULL, 0, so, 12, 100, pk2);
        fl_ns_input(n2, pk2, pl2, now);
        fl_ns_input(n2, pk2, pl2, now);
        fl_ns_input(n2, pk2, pl2, now);
        o2->count = 0;
        fl_ns_input(n2, pk2, pl2, now);   /* third duplicate ACK */
        CHECK(o2->count >= 1);
        CHECK_INT(g32(o2->p[o2->count - 1] + 24), iss2 + 1 + 100);
        CHECK_INT((int)o2->n[o2->count - 1] - 40, 100);
        fl_ns_tcp_release(t2, 0, now);

        /* ---- IPv4 fragment reassembly (out-of-order fragments) ---- */
        udp_cap cap;
        memset(&cap, 0, sizeof cap);
        fl_ns_set_udp_handler(n2, cap_udp, &cap);
        const char *fmsg = "frag-data-1234567890";
        uint8_t full[2048];
        size_t fl2 = build_udp4(SRV_IP, CLI_IP, 9999, 40000, (const uint8_t *)fmsg, strlen(fmsg), full);
        size_t pay = fl2 - 20;
        uint8_t frag[2048];
        memcpy(frag, full, 20);
        size_t f2len = pay - 16;
        frag[2] = (uint8_t)((20 + f2len) >> 8); frag[3] = (uint8_t)(20 + f2len);
        frag[4] = 0x12; frag[5] = 0x34; frag[6] = 0; frag[7] = 2;
        frag[10] = frag[11] = 0;
        uint16_t hc = fl_inet_checksum(frag, 20, 0);
        frag[10] = (uint8_t)(hc >> 8); frag[11] = (uint8_t)hc;
        memcpy(frag + 20, full + 20 + 16, f2len);
        fl_ns_input(n2, frag, 20 + f2len, now);
        CHECK_INT(cap.count, 0);
        memcpy(frag, full, 20);
        frag[2] = (uint8_t)((20 + 16) >> 8); frag[3] = 20 + 16;
        frag[4] = 0x12; frag[5] = 0x34; frag[6] = 0x20; frag[7] = 0;
        frag[10] = frag[11] = 0;
        hc = fl_inet_checksum(frag, 20, 0);
        frag[10] = (uint8_t)(hc >> 8); frag[11] = (uint8_t)hc;
        memcpy(frag + 20, full + 20, 16);
        fl_ns_input(n2, frag, 20 + 16, now);
        CHECK_INT(cap.count, 1);
        CHECK_INT(cap.len, strlen(fmsg));
        CHECK(!memcmp(cap.data, fmsg, strlen(fmsg)));
        fl_ns_stats st2;
        fl_ns_stats_get(n2, &st2);
        CHECK(st2.reassembled >= 1);

        /* ---- outbound fragmentation of a large UDP datagram ---- */
        o2->count = 0;
        static uint8_t bigdg[3000];
        for (size_t i = 0; i < sizeof bigdg; i++) bigdg[i] = (uint8_t)(i & 0xff);
        CHECK_INT(fl_ns_udp_send(n2, 40000, SRV_IP, 9999, bigdg, sizeof bigdg), 0);
        CHECK(o2->count >= 3);
        static uint8_t recon[4096];
        size_t rlen = 0;
        int mf_seen = 0;
        for (int i = 0; i < o2->count; i++) {
            CHECK(o2->n[i] <= 1400);
            uint16_t ff = (uint16_t)(o2->p[i][6] << 8 | o2->p[i][7]);
            size_t off = (size_t)(ff & 0x1fff) * 8;
            if (ff & 0x2000) mf_seen = 1;
            memcpy(recon + off, o2->p[i] + 20, o2->n[i] - 20);
            if (off + o2->n[i] - 20 > rlen) rlen = off + o2->n[i] - 20;
        }
        CHECK(mf_seen);
        CHECK_INT(rlen, sizeof bigdg + 8);
        CHECK(!memcmp(recon + 8, bigdg, sizeof bigdg));

        /* ---- IPv6 TCP + UDP through the tunnel ---- */
        uint8_t cli6[16], srv6[16];
        inet_pton(AF_INET6, "fd00::5", cli6);
        inet_pton(AF_INET6, "fd00::1234", srv6);
        fl_ns_set_ipv6(n2, cli6);
        CHECK(fl_ns_has_ipv6(n2));
        memset(&cap, 0, sizeof cap);
        fl_ns_set_udp6_handler(n2, cap_udp6, &cap);
        o2->count = 0;
        CHECK_INT(fl_ns_udp_send6(n2, 40001, srv6, 9999, (const uint8_t *)"ping6", 5), 0);
        CHECK_INT(o2->count, 1);
        CHECK_INT(o2->p[0][0] >> 4, 6);
        CHECK(!memcmp(o2->p[0] + 24, srv6, 16));
        uint8_t pk6[2048];
        size_t pl6 = build_udp6(srv6, cli6, 9999, 40001, (const uint8_t *)"PING6", 5, pk6);
        fl_ns_input(n2, pk6, pl6, now);
        CHECK_INT(cap.count, 1);
        CHECK(cap.v6);
        CHECK(!memcmp(cap.data, "PING6", 5));

        o2->count = 0;
        fl_ns_tcp *t6 = fl_ns_tcp_connect6(n2, srv6, 80, now);
        CHECK(t6 != NULL);
        CHECK_INT(o2->count, 1);
        CHECK_INT(o2->p[0][0] >> 4, 6);
        uint16_t lp6 = (uint16_t)(o2->p[0][40] << 8 | o2->p[0][41]);
        uint32_t iss6 = g32(o2->p[0] + 44);
        static const uint8_t opts6[12] = {2,4,0x05,0x14, 3,3,2, 4,2, 1,1,1};
        pl6 = build_tcp6(srv6, cli6, 80, lp6, 5000, iss6 + 1, 0x12, NULL, 0, opts6, 12, pk6);
        fl_ns_input(n2, pk6, pl6, now);
        CHECK(fl_ns_tcp_connected(t6));
        o2->count = 0;
        CHECK_INT(fl_ns_tcp_write(t6, (const uint8_t *)"hi6", 3, now), 3);
        CHECK(o2->count >= 1);
        CHECK_INT(o2->p[o2->count - 1][0] >> 4, 6);
        pl6 = build_tcp6(srv6, cli6, 80, lp6, 5001, iss6 + 1 + 3, 0x18,
                         (const uint8_t *)"HI6", 3, NULL, 0, pk6);
        fl_ns_input(n2, pk6, pl6, now);
        CHECK_INT(fl_ns_tcp_readable(t6), 3);
        char rb6[8] = "";
        CHECK_INT(fl_ns_tcp_read(t6, (uint8_t *)rb6, 3, now), 3);
        CHECK(!memcmp(rb6, "HI6", 3));
        fl_ns_tcp_release(t6, 0, now);
        fl_ns_free(n2);
        free(o2);
    }

    fl_ns_free(ns);
    free(out);
}

/* ================================================================ proxy mode end to end */

typedef struct ctr3 { unsigned calls; } ctr3;
static void ctr3_rand(void *u, uint8_t *out, size_t n) {
    ctr3 *r = u;
    char lbl[32];
    snprintf(lbl, sizeof lbl, "f3-test-%u", r->calls++);
    uint8_t h[32];
    fl_sha256(lbl, strlen(lbl), h);
    for (size_t i = 0; i < n; i++) out[i] = h[i % 32];
}

typedef struct gw3 {
    pthread_t th;
    volatile int stop;
    fl_wg_peer peer;
    fl_wg_transport *tr;
    fake_srv srv;
    int handshakes;
    pthread_mutex_t mu;
} gw3;

typedef struct gw_out { gw3 *g; } gw_out;

static void gw_send_back(void *u, const uint8_t *p, size_t n) {
    gw3 *g = u;
    static uint8_t enc[4096];
    long e = fl_wg_encrypt(&g->peer, fl_mono_ms(), p, n, enc, sizeof enc);
    if (e > 0) g->tr->send(g->tr, enc, (size_t)e);
}

static void *gw3_run(void *arg) {
    gw3 *g = arg;
    static uint8_t buf[70000], dec[70000];
    while (!g->stop) {
        struct pollfd pf = { g->tr->pollfd(g->tr), POLLIN, 0 };
        poll(&pf, 1, 20);
        long n;
        while ((n = g->tr->recv(g->tr, buf, sizeof buf)) > 0) {
            long long now = fl_mono_ms();
            int ty = fl_wg_msg_type(buf, (size_t)n);
            pthread_mutex_lock(&g->mu);
            if (ty == FL_WG_MSG_INITIATION) {
                uint8_t r[FL_WG_RESPONSE_LEN];
                if (!fl_wg_consume_initiation(&g->peer, now, buf, (size_t)n) && !fl_wg_create_response(&g->peer, now, r)) {
                    g->tr->send(g->tr, r, sizeof r);
                    g->handshakes++;
                }
            } else if (ty == FL_WG_MSG_DATA) {
                long d = fl_wg_decrypt(&g->peer, now, buf, (size_t)n, dec, sizeof dec);
                size_t ip = d > 0 ? fl_wg_ip_len(dec, (size_t)d) : 0;
                if (ip) fake_input(&g->srv, dec, ip, gw_send_back, g);
            }
            pthread_mutex_unlock(&g->mu);
        }
    }
    return NULL;
}

typedef struct tr3 { int fd; int used; int asked_tcp; } tr3;
static fl_wg_transport *make_tr3(void *u, int tcp, const char *host, int port) {
    tr3 *h = u;
    h->asked_tcp = tcp;
    if (h->used) return NULL;
    h->used = 1;
    return fl_wg_fd_transport(h->fd, 0);
}

static int count_runs;
static int never_run(void *u, const char *const *argv) { (void)u; (void)argv; count_runs++; return 0; }

static int tcp_to(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&a, sizeof a)) { close(fd); return -1; }
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    return fd;
}

/* SOCKS5 CONNECT via our proxy; returns the fd after a successful reply */
static int socks_open(int port, const char *host, uint32_t ip, uint16_t dport, uint8_t *rep_out) {
    int fd = tcp_to(port);
    if (fd < 0) return -1;
    uint8_t g[3] = { 5, 1, 0 }, sel[2];
    send(fd, g, 3, 0);
    if (rd_exact(fd, sel, 2) || sel[1] != 0) { close(fd); return -1; }
    uint8_t rq[300];
    size_t n = 0;
    rq[n++] = 5; rq[n++] = 1; rq[n++] = 0;
    if (host) { rq[n++] = 3; rq[n++] = (uint8_t)strlen(host); memcpy(rq + n, host, strlen(host)); n += strlen(host); }
    else { rq[n++] = 1; for (int i = 0; i < 4; i++) rq[n++] = (uint8_t)(ip >> (24 - 8 * i)); }
    rq[n++] = (uint8_t)(dport >> 8); rq[n++] = (uint8_t)dport;
    send(fd, rq, n, 0);
    uint8_t rep[10];
    if (rd_exact(fd, rep, 10)) { close(fd); return -1; }
    if (rep_out) *rep_out = rep[1];
    if (rep[1] != 0) { close(fd); return -1; }
    return fd;
}

typedef struct echo_srv { int lfd; pthread_t th; } echo_srv;
static void *echo_run(void *arg) {
    echo_srv *e = arg;
    int fd = accept(e->lfd, NULL, NULL);
    if (fd < 0) return NULL;
    char b[256];
    ssize_t n;
    while ((n = recv(fd, b, sizeof b, 0)) > 0) { send(fd, "direct:", 7, 0); send(fd, b, (size_t)n, 0); }
    close(fd);
    return NULL;
}


/* one-shot-ish UDP echo server on 127.0.0.1 (direct-egress target) */
typedef struct udp_echo { int fd; volatile int stop; } udp_echo;
static void *udp_echo_fn(void *u) {
    udp_echo *e = u;
    while (!e->stop) {
        struct pollfd pf = { e->fd, POLLIN, 0 };
        if (poll(&pf, 1, 50) <= 0) continue;
        uint8_t buf[2048];
        struct sockaddr_storage from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(e->fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
        if (n < 0) continue;
        for (ssize_t i = 0; i < n; i++)
            if (buf[i] >= 'a' && buf[i] <= 'z') buf[i] = (uint8_t)(buf[i] - 32);
        connect(e->fd, (struct sockaddr *)&from, fl);
        send(e->fd, buf, (size_t)n, 0);
    }
    return NULL;
}

/* packet responder for a bare fl_proxy: fake server on the other end */
typedef struct gw_resp { int fd; fake_srv srv; volatile int stop; } gw_resp;
static void gw_resp_out(void *u, const uint8_t *p, size_t n) {
    gw_resp *g = u;
    ssize_t w = write(g->fd, p, n);
    (void)w;
}
static void *gw_resp_fn(void *u) {
    gw_resp *g = u;
    while (!g->stop) {
        struct pollfd pf = { g->fd, POLLIN, 0 };
        if (poll(&pf, 1, 50) <= 0) continue;
        uint8_t buf[65536];
        ssize_t n = read(g->fd, buf, sizeof buf);
        if (n <= 0) continue;
        fake_input(&g->srv, buf, (size_t)n, gw_resp_out, g);
    }
    return NULL;
}

static int socks_assoc(int port, uint16_t *relay_port) {
    int fd = tcp_to(port);
    if (fd < 0) return -1;
    uint8_t gg[3] = { 5, 1, 0 }, sel[2];
    send(fd, gg, 3, 0);
    if (rd_exact(fd, sel, 2)) { close(fd); return -1; }
    uint8_t rq[10] = { 5, 3, 0, 1, 0, 0, 0, 0, 0, 0 };
    send(fd, rq, 10, 0);
    uint8_t rp[10];
    if (rd_exact(fd, rp, 10) || rp[1] != 0) { close(fd); return -1; }
    *relay_port = (uint16_t)(rp[8] << 8 | rp[9]);
    return fd;
}

static int socks_open6(int port, const char *addr, uint16_t dport, uint8_t *rep_out) {
    int fd = tcp_to(port);
    if (fd < 0) return -1;
    uint8_t gg[3] = { 5, 1, 0 }, sel[2];
    send(fd, gg, 3, 0);
    if (rd_exact(fd, sel, 2)) { close(fd); return -1; }
    uint8_t rq[22] = { 5, 1, 0, 4 };
    inet_pton(AF_INET6, addr, rq + 4);
    rq[20] = (uint8_t)(dport >> 8); rq[21] = (uint8_t)dport;
    send(fd, rq, 22, 0);
    uint8_t rp[22];
    if (rd_exact(fd, rp, 22)) { close(fd); return -1; }
    *rep_out = rp[1];
    return fd;
}

void suite_proxymode(void) {
    fl_config cfg;
    fl_client c;
    mock_http m;
    fl_config_init(&cfg);
    fl_set_str(&cfg.device_id, "0123456789abcdef0123456789abcdef");
    fl_set_str(&cfg.company.code, "acme");
    fl_set_str(&cfg.company.domain, "https://vpn.acme.test");
    mock_init(&m);
    fl_client_init(&c, &cfg, mock_transport(&m));
    c.clock = fixed_clock3;

    uint8_t gpriv[32], gpub[32], cpriv[32], cpub[32];
    fl_x25519_keygen(gpriv, gpub);
    ctr3 probe = { 0 };
    ctr3_rand(&probe, cpriv, 32);
    cpriv[0] &= 248; cpriv[31] = (uint8_t)((cpriv[31] & 127) | 64);
    fl_x25519_public(cpriv, cpub);
    char *gpub_b64 = fl_base64_encode(gpub, 32);
    char body[2048];
    snprintf(body, sizeof body,
             "{\"code\":0,\"data\":{\"ip\":\"10.200.0.5\",\"ip_mask\":\"24\",\"public_key\":\"%s\",\"protocol_version\":\"v2\","
             "\"sign_token\":\"tok-1\",\"setting\":{\"vpn_mtu\":1380,\"vpn_dns\":\"10.0.0.53\","
             "\"vpn_dns_domain_split\":[\"corp.example\"],\"vpn_route_split\":[\"10.0.0.0/8\"]}}}", gpub_b64);
    mock_add(&m, "/api/mfa/code/verify", 200, "{\"code\":0}", NULL);
    mock_add(&m, "/vpn/ping", 200, "{\"code\":0}", NULL);
    mock_add(&m, "/vpn/conn", 200, body, NULL);
    for (int i = 0; i < 10; i++) mock_add(&m, "/vpn/report", 200, "{\"code\":0}", NULL);

    gw3 *g = calloc(1, sizeof *g);
    pthread_mutex_init(&g->mu, NULL);
    fl_wg_peer_init(&g->peer, gpriv, cpub, NULL, FL_WG_ID_CORPLINK);
    int wire[2];
    socketpair(AF_UNIX, SOCK_DGRAM, 0, wire);
    g->tr = fl_wg_fd_transport(wire[1], 0);
    pthread_create(&g->th, NULL, gw3_run, g);

    tr3 hook = { wire[0], 0, -1 };
    ctr3 rng = { 0 };
    fl_vpn_opts o;
    fl_vpn_opts_init(&o);
    o.mode = FL_MODE_PROXY;
    o.proxy_port = 0;                 /* ephemeral */
    o.proxy_direct = 1;
    o.otp = "112233";
    o.runner.run = never_run;         /* proxy mode must not run ip/nmcli */
    o.make_transport = make_tr3;
    o.transport_user = &hook;
    o.report_interval_ms = 60000;
    o.wg_rand = ctr3_rand;
    o.wg_rand_user = &rng;
    /* skip_priv_check deliberately NOT set: proxy mode needs no privileges */

    fl_vpn *v = calloc(1, sizeof *v);
    fl_vpn_init(v, &c);
    fl_vpn_node node = { .id = 1, .display_name = (char *)"Shanghai", .ip = (char *)"203.0.113.9", .api_port = 8443,
                         .vpn_port = 51820, .protocol_mode = 0 };
    int rc = fl_vpn_connect(v, &node, &o);
    fl_vpn_status st;
    fl_vpn_status_get(v, &st);
    if (rc) fprintf(stderr, "proxy connect failed: %s\n", st.error);
    CHECK_INT(rc, 0);
    CHECK_INT(st.state, FL_VPN_CONNECTED);
    CHECK_INT(st.mode, FL_MODE_PROXY);
    CHECK(st.proxy_port > 0);
    CHECK_STR(st.proxy_listen, "127.0.0.1");
    CHECK_STR(st.upstream, "direct");
    CHECK_INT(st.forced_tcp, 0);
    CHECK_INT(hook.asked_tcp, 0);
    CHECK_INT(count_runs, 0);
    /* OTP verified on the tenant first, then ping + conn with sign_token "" */
    fl_vpn_lock_client(v);
    CHECK(strstr(m.reqs[0].url, "/api/mfa/code/verify") != NULL);
    CHECK(strstr(m.reqs[1].url, "/vpn/ping") != NULL);
    CHECK(strstr(m.reqs[2].url, "/vpn/conn") != NULL);
    CHECK(strstr(m.reqs[2].body, "\"sign_token\":\"\"") != NULL);
    CHECK(strstr(m.reqs[2].body, "\"otp\":\"112233\"") != NULL);
    fl_vpn_unlock_client(v);
    CHECK_STR(v->sign_token, "tok-1");

    /* 1. SOCKS5 to an IPv4 target inside the split routes -> tunnel */
    uint8_t rep = 0xff;
    int fd = socks_open(st.proxy_port, NULL, SRV_IP, 80, &rep);
    CHECK(fd >= 0);
    if (fd >= 0) {
        send(fd, "hello tunnel", 12, 0);
        char back[32] = "";
        CHECK_INT(rd_exact(fd, back, 12), 0);
        CHECK(!memcmp(back, "HELLO TUNNEL", 12));
        shutdown(fd, SHUT_WR);
        char e;
        CHECK_INT((int)recv(fd, &e, 1, 0), 0);   /* clean EOF after the server's FIN */
        close(fd);
    }

    /* 2. SOCKS5 with a split-domain name -> VPN DNS through the tunnel -> tunnel */
    fd = socks_open(st.proxy_port, "intranet.corp.example", 0, 8080, &rep);
    CHECK(fd >= 0);
    if (fd >= 0) {
        send(fd, "abc", 3, 0);
        char back[8] = "";
        CHECK_INT(rd_exact(fd, back, 3), 0);
        CHECK(!memcmp(back, "ABC", 3));
        close(fd);
    }
    pthread_mutex_lock(&g->mu);
    CHECK_INT(g->srv.dns_q, 1);
    pthread_mutex_unlock(&g->mu);

    /* 3. HTTP CONNECT on the same port -> tunnel */
    fd = tcp_to(st.proxy_port);
    CHECK(fd >= 0);
    if (fd >= 0) {
        const char *rq = "CONNECT 10.1.2.3:443 HTTP/1.1\r\nHost: 10.1.2.3:443\r\n\r\n";
        send(fd, rq, strlen(rq), 0);
        char resp[128] = "";
        size_t k = 0;
        while (k < sizeof resp - 1 && recv(fd, resp + k, 1, 0) == 1) {
            k++;
            if (k >= 4 && !memcmp(resp + k - 4, "\r\n\r\n", 4)) break;
        }
        CHECK(!strncmp(resp, "HTTP/1.1 200", 12));
        send(fd, "tls?", 4, 0);
        char back[8] = "";
        CHECK_INT(rd_exact(fd, back, 4), 0);
        CHECK(!memcmp(back, "TLS?", 4));
        close(fd);
    }

    /* 4. plain HTTP forward: absolute-form rewritten, Proxy-* dropped */
    fd = tcp_to(st.proxy_port);
    CHECK(fd >= 0);
    if (fd >= 0) {
        const char *rq = "GET http://10.1.2.3/x?y=1 HTTP/1.1\r\nHost: 10.1.2.3\r\nProxy-Connection: keep-alive\r\n\r\n";
        send(fd, rq, strlen(rq), 0);
        const char *want = "GET /X?Y=1 HTTP/1.1\r\nHOST: 10.1.2.3\r\nCONNECTION: CLOSE\r\n\r\n";   /* echo uppercases */
        char back[256] = "";
        CHECK_INT(rd_exact(fd, back, strlen(want)), 0);
        CHECK_STR(back, want);
        close(fd);
    }

    /* 5. a destination outside the split routes goes direct (loopback echo) */
    echo_srv es;
    int eport;
    es.lfd = listen_any(&eport);
    pthread_create(&es.th, NULL, echo_run, &es);
    fd = socks_open(st.proxy_port, NULL, 0x7f000001, (uint16_t)eport, &rep);
    CHECK(fd >= 0);
    if (fd >= 0) {
        send(fd, "x", 1, 0);
        char back[16] = "";
        CHECK_INT(rd_exact(fd, back, 8), 0);
        CHECK(!memcmp(back, "direct:x", 8));
        close(fd);
    }
    pthread_join(es.th, NULL);
    close(es.lfd);

    /* 6. UDP ASSOCIATE: tunnel-routed datagrams echo through the gateway,
     * direct-routed ones egress locally, strangers are ignored */
    {
        uint16_t relay_port = 0;
        fd = socks_assoc(st.proxy_port, &relay_port);
        CHECK(fd >= 0);
        CHECK(relay_port != 0);
        int ufd = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in la = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001) };
        bind(ufd, (struct sockaddr *)&la, sizeof la);
        struct timeval utv = { 5, 0 };
        setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &utv, sizeof utv);
        struct sockaddr_in relay = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001),
                                     .sin_port = htons(relay_port) };
        uint8_t dg[64] = { 0, 0, 0, 1, 10, 1, 2, 3, 0x27, 0x0f };   /* 10.1.2.3:9999 */
        memcpy(dg + 10, "udp hello", 9);
        connect(ufd, (struct sockaddr *)&relay, sizeof relay);
        send(ufd, dg, 19, 0);
        uint8_t rb[64];
        ssize_t rn = recv(ufd, rb, sizeof rb, 0);
        CHECK_INT(rn, 19);
        CHECK_INT(rb[3], 1);
        CHECK(!memcmp(rb + 4, dg + 4, 6));
        CHECK(!memcmp(rb + 10, "UDP HELLO", 9));

        /* a different local UDP endpoint is not the associated client */
        int ufd2 = socket(AF_INET, SOCK_DGRAM, 0);
        bind(ufd2, (struct sockaddr *)&la, sizeof la);
        struct timeval stv = { 0, 300000 };
        setsockopt(ufd2, SOL_SOCKET, SO_RCVTIMEO, &stv, sizeof stv);
        memcpy(dg + 10, "stranger!", 9);
        connect(ufd2, (struct sockaddr *)&relay, sizeof relay);
        send(ufd2, dg, 19, 0);
        CHECK(recv(ufd2, rb, sizeof rb, 0) < 0);
        close(ufd2);

        /* direct-routed destination (127.0.0.1) egresses locally */
        udp_echo ue = { .fd = socket(AF_INET, SOCK_DGRAM, 0), .stop = 0 };
        bind(ue.fd, (struct sockaddr *)&la, sizeof la);
        socklen_t ll = sizeof la;
        getsockname(ue.fd, (struct sockaddr *)&la, &ll);
        pthread_t uth;
        pthread_create(&uth, NULL, udp_echo_fn, &ue);
        uint8_t dg2[64] = { 0, 0, 0, 1, 127, 0, 0, 1,
                            (uint8_t)(ntohs(la.sin_port) >> 8), (uint8_t)ntohs(la.sin_port) };
        memcpy(dg2 + 10, "direct udp", 10);
        send(ufd, dg2, 20, 0);
        rn = recv(ufd, rb, sizeof rb, 0);
        CHECK_INT(rn, 20);
        CHECK(!memcmp(rb + 10, "DIRECT UDP", 10));
        ue.stop = 1;
        pthread_join(uth, NULL);
        close(ue.fd);
        close(ufd);
        close(fd);
    }

    /* 6b. IPv6 through the tunnel: bare fl_proxy with a tunnel IPv6
     * address and an fd00::/8 route, fake server on the packet fd */
    {
        int sv[2];
        CHECK_INT(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv), 0);
        gw_resp gw;
        memset(&gw, 0, sizeof gw);
        gw.fd = sv[1];
        pthread_t gth;
        pthread_create(&gth, NULL, gw_resp_fn, &gw);
        fl_proxy_cfg pc;
        memset(&pc, 0, sizeof pc);
        pc.port = 0;
        pc.tun_ip = CLI_IP;
        inet_pton(AF_INET6, "fd00::5", pc.tun_ip6);
        pc.has_tun_ip6 = 1;
        pc.mtu = 1400;
        pc.direct = 1;
        fl_strlist_add(&pc.routes6, "fd00::/8");
        char perr[128] = "";
        fl_proxy *px = fl_proxy_start(&pc, sv[0], perr, sizeof perr);
        CHECK(px != NULL);
        if (px) {
            int pport = fl_proxy_port(px);
            /* TCP CONNECT to an IPv6 tunnel target */
            uint8_t rep6 = 0xff;
            int fd6 = socks_open6(pport, "fd00::1234", 80, &rep6);
            CHECK(fd6 >= 0);
            CHECK_INT(rep6, 0);
            if (fd6 >= 0) {
                send(fd6, "hello6", 6, 0);
                char b6[16] = "";
                CHECK_INT(rd_exact(fd6, (uint8_t *)b6, 6), 0);
                CHECK(!memcmp(b6, "HELLO6", 6));
                close(fd6);
            }
            /* UDP ASSOCIATE to an IPv6 tunnel target */
            uint16_t relay6 = 0;
            int afd = socks_assoc(pport, &relay6);
            CHECK(afd >= 0);
            int ufd = socket(AF_INET, SOCK_DGRAM, 0);
            struct sockaddr_in la = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001) };
            bind(ufd, (struct sockaddr *)&la, sizeof la);
            struct timeval utv = { 5, 0 };
            setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &utv, sizeof utv);
            struct sockaddr_in relay = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001),
                                         .sin_port = htons(relay6) };
            uint8_t dg[64] = { 0, 0, 0, 4 };
            inet_pton(AF_INET6, "fd00::1234", dg + 4);
            dg[20] = 0x27; dg[21] = 0x0f;
            memcpy(dg + 22, "udp6 hi", 7);
            connect(ufd, (struct sockaddr *)&relay, sizeof relay);
            send(ufd, dg, 29, 0);
            uint8_t rb[64];
            ssize_t rn = recv(ufd, rb, sizeof rb, 0);
            CHECK_INT(rn, 29);
            CHECK_INT(rb[3], 4);
            CHECK(!memcmp(rb + 4, dg + 4, 18));
            CHECK(!memcmp(rb + 22, "UDP6 HI", 7));
            close(ufd);
            if (afd >= 0) close(afd);
            fl_proxy_stop(px);
        }
        fl_proxy_cfg_free(&pc);
        gw.stop = 1;
        pthread_join(gth, NULL);
        close(sv[0]);
        close(sv[1]);
    }

    msleep(100);
    fl_vpn_status_get(v, &st);
    CHECK(st.proxy.conns_tunnel >= 4);
    CHECK_INT(st.proxy.conns_direct, 1);
    CHECK(st.wg.tx_bytes > 0 && st.wg.rx_bytes > 0);

    fl_vpn_disconnect(v);
    fl_vpn_status_get(v, &st);
    CHECK_INT(st.state, FL_VPN_DISCONNECTED);
    CHECK_INT(count_runs, 0);
    fd = tcp_to(st.proxy_port ? st.proxy_port : 1);
    CHECK(fd < 0);                    /* listener closed */
    if (fd >= 0) close(fd);
    fl_vpn_free(v);
    free(v);

    /* 7. upstream proxy set: the WireGuard transport is forced to TCP */
    g->stop = 1;
    pthread_join(g->th, NULL);
    fl_wg_transport_destroy(g->tr);
    fl_wg_peer_wipe(&g->peer);
    memset(&g->srv, 0, sizeof g->srv);
    g->stop = 0;
    fl_wg_peer_init(&g->peer, gpriv, cpub, NULL, FL_WG_ID_CORPLINK);
    socketpair(AF_UNIX, SOCK_DGRAM, 0, wire);
    g->tr = fl_wg_fd_transport(wire[1], 0);
    pthread_create(&g->th, NULL, gw3_run, g);
    hook.fd = wire[0];
    hook.used = 0;
    hook.asked_tcp = -1;
    rng.calls = 0;
    fl_set_str(&cfg.upstream_proxy, "socks5://127.0.0.1:10808");
    mock_add(&m, "/vpn/ping", 200, "{\"code\":0}", NULL);
    mock_add(&m, "/vpn/conn", 200, body, NULL);
    o.otp = NULL;
    v = calloc(1, sizeof *v);
    fl_vpn_init(v, &c);
    rc = fl_vpn_connect(v, &node, &o);
    fl_vpn_status_get(v, &st);
    if (rc) fprintf(stderr, "upstream connect failed: %s\n", st.error);
    CHECK_INT(rc, 0);
    CHECK_INT(hook.asked_tcp, 1);
    CHECK_INT(st.forced_tcp, 1);
    CHECK_STR(st.upstream, "socks5 127.0.0.1:10808");
    fl_vpn_lock_client(v);
    CHECK_STR(mock_last(&m)->proxy ? mock_last(&m)->proxy : "", "socks5h://127.0.0.1:10808");
    fl_vpn_unlock_client(v);
    fl_vpn_disconnect(v);
    fl_vpn_free(v);
    free(v);

    g->stop = 1;
    pthread_join(g->th, NULL);
    fl_wg_transport_destroy(g->tr);
    fl_wg_peer_wipe(&g->peer);
    pthread_mutex_destroy(&g->mu);
    free(g);
    free(gpub_b64);
    fl_client_free(&c);
    fl_config_free(&cfg);
    mock_free(&m);
}
