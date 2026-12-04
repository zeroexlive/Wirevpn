/* VPN layer: node API (/vpn/conn, /vpn/report) against the mock transport,
 * routes/TUN command plans (recorded, never executed), resolv.conf and the
 * DNS proxy on unprivileged ports, and a full fl_vpn connect -> traffic ->
 * report -> disconnect run against an in-process WireGuard "gateway" over a
 * socketpair. No root, no network, no real TUN. */
#include "test.h"
#include "mock_http.h"
#include "fl_api.h"
#include "fl_crypto.h"
#include "fl_dns.h"
#include "fl_netcfg.h"
#include "fl_util.h"
#include "fl_vpn.h"
#include "fl_vpn_api.h"
#include "fl_wg_crypto.h"
#include "fl_wg_noise.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static long long fixed_clock(void *u) { (void)u; return 1700000000LL; }

static const char TEST_SECRET[] = "feilian-c-test-secret";
static const char DEVICE_ID[] = "0123456789abcdef0123456789abcdef";

static void setup(fl_config *cfg, fl_client *c, mock_http *m) {
    fl_config_init(cfg);
    fl_set_str(&cfg->device_id, DEVICE_ID);
    fl_set_str(&cfg->device_name, "DESKTOP-ABC1234");
    fl_set_str(&cfg->company.code, " ACME-Corp ");
    fl_set_str(&cfg->company.domain, "https://vpn.acme.test");
    fl_jar_put(&cfg->jar, "csrf-token", "tok123", "vpn.acme.test", "/", 1, 0);
    fl_jar_put(&cfg->jar, "vpn-token", "jwtABC", "vpn.acme.test", "/", 1, 0);
    cfg->logged_in = 1;
    mock_init(m);
    fl_client_init(c, cfg, mock_transport(m));
    c->clock = fixed_clock;
    fl_client_set_sign_secret(c, (const uint8_t *)TEST_SECRET, strlen(TEST_SECRET));
}

static void teardown(fl_config *cfg, fl_client *c, mock_http *m) {
    fl_client_free(c);
    fl_config_free(cfg);
    mock_free(m);
}

static fl_vpn_node make_node(const char *ip, int proto) {
    fl_vpn_node n;
    memset(&n, 0, sizeof n);
    n.id = 7;
    n.name = (char *)"gw-sh";
    n.display_name = (char *)"Shanghai";
    n.ip = (char *)ip;
    n.api_port = 8443;
    n.vpn_port = 51820;
    n.protocol_mode = proto;
    return n;
}

static long varint(const uint8_t *p, size_t n, uint64_t *v) {
    *v = 0;
    for (size_t i = 0; i < n && i < 10; i++) {
        *v |= (uint64_t)(p[i] & 0x7f) << (7 * i);
        if (!(p[i] & 0x80)) return (long)i + 1;
    }
    return -1;
}

/* split URL query (after '?') */
static const char *url_query(const char *url) {
    const char *q = strchr(url, '?');
    return q ? q + 1 : "";
}

#define CONN_OK_FMT "{\"code\":0,\"data\":{\"ip\":\"10.200.0.5\",\"ip_mask\":\"255.255.255.0\",\"public_key\":\"%s\"," \
    "\"protocol_version\":\"v2\",\"sign_token\":\"st-1\",\"setting\":{\"vpn_mtu\":1380,\"vpn_dns\":\"10.0.0.53\"," \
    "\"vpn_dns_backup\":\"10.0.0.54\",\"vpn_dns_domain_split\":[\"corp.example\"],\"vpn_route_split\":[\"10.0.0.0/8\"," \
    "\"172.16.5.4\"],\"vpn_route_full\":[\"0.0.0.0/0\"],\"v6_route_split\":[\"fd00::/8\"],\"exclude_route\":[\"10.99.0.0/16\"]," \
    "\"search_domain\":[\"corp.example\"],\"vpn_global_exclude\":{\"ips\":[\"10.98.0.0/16\"]}}}}"

/* ------------------------------------------------------------ suite: vpnapi */

void suite_vpnapi(void) {
    fl_config cfg;
    fl_client c;
    mock_http m;
    fl_resp r;
    char body[2048];
    uint8_t spub[32];
    for (int i = 0; i < 32; i++) spub[i] = (uint8_t)(i * 7 + 1);
    char *spub_b64 = fl_base64_encode(spub, 32);
    snprintf(body, sizeof body, CONN_OK_FMT, spub_b64);

    /* --- /vpn/conn request construction + signing (mask 542) */
    setup(&cfg, &c, &m);
    mock_add(&m, "/vpn/conn", 200, body, NULL);
    fl_vpn_node n = make_node("10.9.8.7", 0);
    fl_vpn_conn_req rq = { 0, 1, 0, "Q0xJRU5UUFVCS0VZQ0xJRU5UUFVCS0VZQ0xJRU5UUA==", "123456" };
    fl_vpn_peer_cfg pc;
    CHECK_INT(fl_api_vpn_conn(&c, &n, &rq, &pc, &r), FL_OK);
    fl_resp_free(&r);
    CHECK_INT(m.nreqs, 1);
    const mock_req *q = &m.reqs[0];
    CHECK_STR(q->method, "POST");
    CHECK(!strncmp(q->url, "https://10.9.8.7:8443/vpn/conn?", 31));
    CHECK(strstr(q->url, "os=Windows") != NULL);
    CHECK(strstr(q->url, "app_version=3.2.16") != NULL);
    CHECK(strstr(q->url, "build_number=8362") != NULL);
    CHECK(strstr(q->url, "timestamp=1700000000") != NULL);
    /* body shape + key order of the Android 3.2.16 client (user's reference client) */
    CHECK_STR(q->body, "{\"mode\":\"Split\",\"public_key\":\"Q0xJRU5UUFVCS0VZQ0xJRU5UUFVCS0VZQ0xJRU5UUA==\","
                       "\"otp\":\"123456\",\"export_id\":0,\"sign_token\":\"\",\"not_auto\":true}");
    CHECK(strstr(q->body, "smac") == NULL);              /* never the real MAC */
    CHECK_STR(mock_header(q, "jwt-token"), "jwtABC");    /* = cookie vpn-token */
    CHECK_STR(mock_header(q, "csrf-token"), "tok123");
    CHECK_STR(mock_header(q, "User-Agent"), "CorpLink/3.2.16 (windows; Windows 10.0.19045; en)");
    const char *cookie = mock_header(q, "Cookie");
    CHECK(cookie && strstr(cookie, "vpn-token=jwtABC"));
    const char *sign = mock_header(q, "Sign");
    CHECK(sign && !strncmp(sign, "v1;", 3));
    if (sign) {
        uint8_t pb[128];
        long pl = fl_base64_decode(sign + 3, pb, sizeof pb);
        CHECK_INT(pl, 2 + 3 + 2 + 32);
        uint64_t mask = 0;
        CHECK_INT(pb[0], 0x08); CHECK_INT(pb[1], 1);                 /* root_key_version = 1 */
        CHECK_INT(pb[2], 0x18);
        long vl = varint(pb + 3, (size_t)pl - 3, &mask);
        CHECK_INT(mask, 542);
        CHECK_INT(pb[3 + vl], 0x22); CHECK_INT(pb[4 + vl], 32);
        /* independent recomputation from the wire: mask 542 = bits 1,2,3,4,9 =
         * method, path, raw query, sha256(body), jwt-token */
        fl_buf in = {0};
        uint8_t bh[32], key[32], mac[32];
        fl_buf_puts(&in, "POST");
        fl_buf_puts(&in, "/vpn/conn");
        fl_buf_puts(&in, url_query(q->url));
        fl_sha256(q->body, strlen(q->body), bh);
        fl_buf_append(&in, bh, 32);
        fl_buf_puts(&in, "jwtABC");
        const char info[] = "acme-corp|0123456789abcdef0123456789abcdef";
        fl_hkdf_sha256((const uint8_t *)TEST_SECRET, strlen(TEST_SECRET), NULL, 0, (const uint8_t *)info,
                       strlen(info), key, 32);
        fl_hmac_sha256(key, 32, in.data, in.len, mac);
        CHECK(!memcmp(pb + 5 + vl, mac, 32));
        fl_buf_free(&in);
    }
    /* parsed answer */
    CHECK_STR(pc.ip, "10.200.0.5");
    CHECK_INT(pc.prefix, 24);
    CHECK(!memcmp(pc.server_pub, spub, 32));
    CHECK_INT(pc.has_psk, 0);
    CHECK_STR(pc.protocol_version, "v2");
    CHECK_STR(pc.sign_token, "st-1");
    CHECK_INT(pc.mtu, 1380);
    CHECK_INT(pc.dns.n, 2);
    CHECK_STR(pc.dns.v[1], "10.0.0.54");
    CHECK_INT(pc.route_split.n, 2);
    CHECK_INT(pc.exclude_route.n, 2);    /* exclude_route + vpn_global_exclude.ips */
    CHECK_STR(pc.dns_split.v[0], "corp.example");
    fl_vpn_peer_cfg_free(&pc);
    teardown(&cfg, &c, &m);

    /* --- no otp when empty; Full mode string; IPv6 node URL; psk + flattened settings */
    setup(&cfg, &c, &m);
    snprintf(body, sizeof body, "{\"code\":0,\"data\":{\"ip\":\"10.1.1.2/16\",\"public_key\":\"%s\",\"preshared_key\":\"%s\","
             "\"vpn_mtu\":1400,\"vpn_route_full\":\"0.0.0.0/1,128.0.0.0/1\"}}", spub_b64, spub_b64);
    mock_add(&m, "/vpn/conn", 200, body, NULL);
    fl_vpn_node n6 = make_node("fd00::1", 0);
    fl_vpn_conn_req rq2 = { 1, 0, 3, "AAAA", "", "st-prev" };
    CHECK_INT(fl_api_vpn_conn(&c, &n6, &rq2, &pc, &r), FL_OK);
    fl_resp_free(&r);
    CHECK(!strncmp(m.reqs[0].url, "https://[fd00::1]:8443/vpn/conn?", 32));
    CHECK_STR(m.reqs[0].body, "{\"mode\":\"Full\",\"public_key\":\"AAAA\",\"export_id\":3,"
                              "\"sign_token\":\"st-prev\",\"not_auto\":false}");
    CHECK_STR(pc.ip, "10.1.1.2");
    CHECK_INT(pc.prefix, 16);
    CHECK_INT(pc.has_psk, 1);
    CHECK_INT(pc.mtu, 1400);
    CHECK_INT(pc.route_full.n, 2);
    fl_vpn_peer_cfg_free(&pc);
    teardown(&cfg, &c, &m);

    /* --- error envelopes pass through; bad key is a parse error */
    setup(&cfg, &c, &m);
    mock_add(&m, "/vpn/conn", 200, "{\"code\":3002,\"message\":\"otp required\"}", NULL);
    mock_add(&m, "/vpn/conn", 200, "{\"code\":0,\"data\":{\"ip\":\"10.1.1.2\",\"public_key\":\"short\"}}", NULL);
    CHECK_INT(fl_api_vpn_conn(&c, &n, &rq, &pc, &r), FL_CODE_VPN_NEEDS_MFA);
    fl_resp_free(&r);
    CHECK_INT(fl_api_vpn_conn(&c, &n, &rq, &pc, &r), FL_ERR_PARSE);
    fl_resp_free(&r);
    teardown(&cfg, &c, &m);

    /* --- /vpn/report body */
    setup(&cfg, &c, &m);
    mock_add(&m, "/vpn/report", 200, "{\"code\":0}", NULL);
    CHECK_INT(fl_api_vpn_report(&c, &n, 0, "PUB", "10.200.0.5", "100", &r), FL_OK);
    fl_resp_free(&r);
    CHECK_STR(m.reqs[0].body, "{\"mode\":\"Split\",\"public_key\":\"PUB\",\"ip\":\"10.200.0.5\",\"type\":\"100\"}");
    CHECK(!strncmp(m.reqs[0].url, "https://10.9.8.7:8443/vpn/report?", 33));
    CHECK_STR(mock_header(&m.reqs[0], "jwt-token"), "jwtABC");
    CHECK(mock_header(&m.reqs[0], "Sign") == NULL);       /* no default rule for /vpn/report */
    teardown(&cfg, &c, &m);

    /* --- server-pushed setting merge: present keys replace, absent keep */
    memset(&pc, 0, sizeof pc);
    pc.mtu = 1380;
    fl_strlist_add(&pc.dns, "10.0.0.53");
    fl_strlist_add(&pc.route_split, "10.0.0.0/8");
    fl_strlist_add(&pc.search_domain, "corp.example");
    cJSON *upd = cJSON_Parse("{\"vpn_mtu\":1400,\"vpn_dns\":[\"10.0.0.99\"],"
                             "\"vpn_route_split\":[\"172.16.0.0/12\"],\"unknown_key\":[\"x\"]}");
    int changed = fl_vpn_peer_cfg_merge_setting(&pc, upd);
    CHECK_INT(changed, FL_VPN_UPDATE_MTU | FL_VPN_UPDATE_DNS | FL_VPN_UPDATE_ROUTES);
    CHECK_INT(pc.mtu, 1400);
    CHECK_INT(pc.dns.n, 1);
    CHECK_STR(pc.dns.v[0], "10.0.0.99");
    CHECK_INT(pc.route_split.n, 1);
    CHECK_STR(pc.route_split.v[0], "172.16.0.0/12");
    CHECK_STR(pc.search_domain.v[0], "corp.example");   /* absent key: kept */
    cJSON_Delete(upd);
    upd = cJSON_Parse("{\"vpn_mtu\":1400}");
    CHECK_INT(fl_vpn_peer_cfg_merge_setting(&pc, upd), 0);   /* no change */
    cJSON_Delete(upd);
    CHECK_INT(fl_vpn_peer_cfg_merge_setting(&pc, NULL), 0);
    fl_vpn_peer_cfg_free(&pc);
    free(spub_b64);
}

/* ------------------------------------------------------------ command recorder */

typedef struct recorder {
    pthread_mutex_t mu;
    char *lines[256];
    int n;
    const char *fail_on;   /* substring: return 2 for matching commands */
} recorder;

static int rec_run(void *u, const char *const *argv) {
    recorder *r = u;
    fl_buf b = {0};
    for (int i = 0; argv[i]; i++) fl_buf_printf(&b, "%s%s", i ? " " : "", argv[i]);
    pthread_mutex_lock(&r->mu);
    int fail = r->fail_on && strstr(b.data, r->fail_on);
    if (r->n < 256) r->lines[r->n++] = fl_buf_steal(&b); else fl_buf_free(&b);
    pthread_mutex_unlock(&r->mu);
    return fail ? 2 : 0;
}

static void rec_init(recorder *r) { memset(r, 0, sizeof *r); pthread_mutex_init(&r->mu, NULL); }
static void rec_free(recorder *r) {
    for (int i = 0; i < r->n; i++) free(r->lines[i]);
    pthread_mutex_destroy(&r->mu);
}
static int rec_index(recorder *r, const char *line) {
    for (int i = 0; i < r->n; i++) if (!strcmp(r->lines[i], line)) return i;
    return -1;
}

/* ------------------------------------------------------------ suite: net */

void suite_net(void) {
    fl_gateway g;
    const char *route_txt =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
        "eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        "eth0\t0002A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
        "utun\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n";
    CHECK_INT(fl_parse_proc_route(route_txt, &g), 0);
    CHECK_STR(g.dev, "eth0");                 /* lowest metric, utun ignored */
    CHECK_STR(g.gw, "192.168.2.1");
    fl_gateway none;
    CHECK_INT(fl_parse_proc_route("Iface\tDestination\n", &none), -1);

    char out[96];
    CHECK_INT(fl_route_normalise("10.0.0.0/8", out, sizeof out), 4); CHECK_STR(out, "10.0.0.0/8");
    CHECK_INT(fl_route_normalise(" 172.16.5.4 ", out, sizeof out), 4); CHECK_STR(out, "172.16.5.4/32");
    CHECK_INT(fl_route_normalise("fd00::", out, sizeof out), 6); CHECK_STR(out, "fd00::/128");
    CHECK_INT(fl_route_normalise("10.0.0.0/33", out, sizeof out), 0);
    CHECK_INT(fl_route_normalise("corp.example", out, sizeof out), 0);
    CHECK_INT(fl_mask_to_prefix("255.255.255.0"), 24);
    CHECK_INT(fl_mask_to_prefix("255.255.0.0"), 16);
    CHECK_INT(fl_mask_to_prefix("20"), 20);
    CHECK_INT(fl_mask_to_prefix("255.0.255.0"), -1);
    CHECK_INT(fl_mask_to_prefix(""), -1);

    /* plan: split vs full */
    fl_vpn_peer_cfg pc;
    memset(&pc, 0, sizeof pc);
    fl_strlcpy(pc.ip, "10.200.0.5", sizeof pc.ip);
    pc.prefix = 24;
    fl_strlist_add(&pc.route_split, "10.0.0.0/8");
    fl_strlist_add(&pc.route_split, "172.16.5.4");
    fl_strlist_add(&pc.route_split, "10.0.0.0/8");   /* duplicate dropped */
    fl_strlist_add(&pc.v6_split, "fd00::/8");
    fl_strlist_add(&pc.route_full, "0.0.0.0/0");
    fl_strlist_add(&pc.exclude_route, "10.99.0.0/16");
    fl_strlist_add(&pc.dns, "10.0.0.53");
    fl_vpn_node node = make_node("203.0.113.9", 0);
    fl_net_plan plan;
    fl_vpn_build_plan(&node, &pc, 0, &plan);
    CHECK_INT(plan.routes4.n, 2);
    CHECK_STR(plan.routes4.v[1], "172.16.5.4/32");
    CHECK_INT(plan.routes6.n, 1);
    CHECK_INT(plan.mtu, 1400);                    /* default when vpn_mtu absent */
    CHECK_STR(plan.endpoint, "203.0.113.9");
    CHECK_STR(plan.dns_hosts4.v[0], "10.0.0.53/32");
    fl_net_plan full;
    fl_vpn_build_plan(&node, &pc, 1, &full);
    CHECK_INT(full.routes4.n, 2);                 /* 0/0 -> two half defaults */
    CHECK_STR(full.routes4.v[0], "0.0.0.0/1");
    CHECK_STR(full.routes4.v[1], "128.0.0.0/1");
    fl_net_plan_free(&full);

    /* up/down with a recorder and a fake TUN fd */
    recorder rec;
    rec_init(&rec);
    fl_cmd_runner run = { rec_run, &rec };
    int sp[2];
    socketpair(AF_UNIX, SOCK_DGRAM, 0, sp);
    fl_net_state st;
    char err[256];
    plan.mtu = 1380;
    CHECK_INT(fl_net_up(&st, &plan, &g, &run, sp[0], err, sizeof err), 0);
    const char *expect_up[] = {
        "ip link set dev utun mtu 1380",
        "ip addr add 10.200.0.5/24 dev utun",
        "ip link set utun up",
        "ip route add 203.0.113.9/32 via 192.168.2.1 dev eth0",
        "ip route add 10.99.0.0/16 via 192.168.2.1 dev eth0",
        "ip route add 10.0.0.0/8 dev utun",
        "ip route add 172.16.5.4/32 dev utun",
        "ip route add 10.0.0.53/32 dev utun",
        "ip -6 route add fd00::/8 dev utun",
    };
    CHECK_INT(rec.n, (int)FL_ARRAY_LEN(expect_up));
    for (size_t i = 0; i < FL_ARRAY_LEN(expect_up) && (int)i < rec.n; i++) CHECK_STR(rec.lines[i], expect_up[i]);
    int before = rec.n;
    fl_net_down(&st, &run);
    CHECK_STR(rec.lines[before], "ip -6 route del fd00::/8 dev utun");       /* reverse order */
    CHECK(rec_index(&rec, "ip route del 203.0.113.9/32 via 192.168.2.1 dev eth0") > before);
    CHECK(rec_index(&rec, "ip addr del 10.200.0.5/24 dev utun") > before);
    CHECK_STR(rec.lines[rec.n - 1], "ip link set utun down");
    fl_net_down(&st, &run);                                                     /* idempotent */
    CHECK_STR(rec.lines[rec.n - 1], "ip link set utun down");
    CHECK(fcntl(sp[0], F_GETFD) != -1);        /* a test-owned TUN fd is not closed */
    rec_free(&rec);

    /* a failing route rolls back what was added */
    rec_init(&rec);
    rec.fail_on = "route add 172.16.5.4";
    CHECK_INT(fl_net_up(&st, &plan, &g, &run, sp[0], err, sizeof err), -1);
    CHECK(strstr(err, "172.16.5.4") != NULL);
    CHECK(rec_index(&rec, "ip route del 10.0.0.0/8 dev utun") >= 0);
    CHECK(rec_index(&rec, "ip addr del 10.200.0.5/24 dev utun") >= 0);
    rec_free(&rec);

    /* dynamic routes learned while connected: add, dedupe, remove, teardown */
    rec_init(&rec);
    CHECK_INT(fl_net_up(&st, &plan, &g, &run, sp[0], err, sizeof err), 0);
    CHECK_INT(fl_net_add_route(&st, &run, "10.50.0.0/16", err, sizeof err), 1);
    CHECK_INT(fl_net_add_route(&st, &run, "10.50.0.0/16", err, sizeof err), 0);   /* already routed */
    CHECK_INT(fl_net_add_route(&st, &run, "not-a-route", err, sizeof err), -1);
    CHECK(rec_index(&rec, "ip route add 10.50.0.0/16 dev utun") >= 0);
    CHECK_INT(fl_net_remove_route(&st, &run, "10.50.0.0/16", err, sizeof err), 1);
    CHECK_INT(fl_net_remove_route(&st, &run, "10.50.0.0/16", err, sizeof err), 0); /* not ours anymore */
    CHECK_INT(fl_net_add_route(&st, &run, "fd01::/64", err, sizeof err), 1);
    fl_net_down(&st, &run);
    CHECK(rec_index(&rec, "ip -6 route del fd01::/64 dev utun") >= 0);   /* learned routes are undone */
    rec_free(&rec);
    close(sp[0]); close(sp[1]);
    fl_net_plan_free(&plan);
    fl_vpn_peer_cfg_free(&pc);

    /* MTU probing helper: binary search to the largest working size */
    fl_mtu_probe mp;
    fl_mtu_probe_init(&mp, 576, 1400, 0);
    int size;
    while ((size = fl_mtu_probe_next(&mp)) > 0) fl_mtu_probe_report(&mp, size, size <= 1280);
    CHECK_INT(mp.best, 1280);
    CHECK(mp.probes <= 16);
    fl_mtu_probe_init(&mp, 576, 9000, 3);          /* hard probe bound */
    while ((size = fl_mtu_probe_next(&mp)) > 0) fl_mtu_probe_report(&mp, size, 0);
    CHECK_INT(mp.probes, 3);
    CHECK_INT(mp.best, 0);
    CHECK_INT(fl_mtu_tunnel_for_path(1500, 0, 0), 1440);
    CHECK_INT(fl_mtu_tunnel_for_path(1500, 1, 1), 1416);
    CHECK_INT(fl_mtu_tunnel_for_path(600, 0, 0), 576);
    CHECK_INT(fl_mtu_tcp_mss(1400, 0), 1360);
    CHECK_INT(fl_mtu_tcp_mss(1400, 1), 1340);

    /* privilege check agrees with the effective uid / capabilities */
    char why[256] = "";
    int pr = fl_net_check_privileges(why, sizeof why);
    if (geteuid() == 0) CHECK_INT(pr, 0);
    else if (pr) CHECK(strstr(why, "CAP_NET_ADMIN") != NULL);
}
