/* fl_vpn.c - see fl_vpn.h */
#include "fl_vpn.h"
#include "fl_util.h"
#include "fl_wg_crypto.h"
#include "fl_upstream.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define FL_VPN_DEFAULT_MTU 1400   /* [U] vendor default when vpn_mtu is absent */

const char *fl_vpn_state_str(fl_vpn_state s) {
    switch (s) {
    case FL_VPN_DISCONNECTED: return "disconnected";
    case FL_VPN_CONNECTING: return "connecting";
    case FL_VPN_CONNECTED: return "connected";
    case FL_VPN_DISCONNECTING: return "disconnecting";
    case FL_VPN_ERROR: return "error";
    }
    return "?";
}

void fl_fmt_bytes(unsigned long long n, char *out, size_t cap) {
    if (n < 1024) snprintf(out, cap, "%llu B", n);
    else if (n < 1024ULL * 1024) snprintf(out, cap, "%.1f KiB", (double)n / 1024.0);
    else if (n < 1024ULL * 1024 * 1024) snprintf(out, cap, "%.1f MiB", (double)n / (1024.0 * 1024.0));
    else snprintf(out, cap, "%.2f GiB", (double)n / (1024.0 * 1024.0 * 1024.0));
}

void fl_vpn_opts_init(fl_vpn_opts *o) {
    memset(o, 0, sizeof *o);
    o->protocol = -1;
    o->tun_fd = -1;
    o->not_auto = 1;
}

void fl_vpn_init(fl_vpn *v, fl_client *c) {
    memset(v, 0, sizeof *v);
    v->client = c;
    v->net.tun_fd = -1;
    v->pkt_fd = -1;
    pthread_mutex_init(&v->mu, NULL);
    pthread_mutex_init(&v->net_mu, NULL);
    pthread_mutex_init(&v->client_mu, NULL);
    pthread_mutex_init(&v->rep_mu, NULL);
    pthread_cond_init(&v->rep_cv, NULL);
}

static void node_free(fl_vpn_node *n) {
    free(n->name); free(n->display_name); free(n->icon); free(n->ip); free(n->tag_name);
    memset(n, 0, sizeof *n);
}

static void node_copy(fl_vpn_node *d, const fl_vpn_node *s) {
    *d = *s;
    d->name = fl_strdup(s->name);
    d->display_name = fl_strdup(s->display_name);
    d->icon = fl_strdup(s->icon);
    d->ip = fl_strdup(s->ip);
    d->tag_name = fl_strdup(s->tag_name);
}

void fl_vpn_free(fl_vpn *v) {
    fl_vpn_disconnect(v);
    node_free(&v->node);
    pthread_cond_destroy(&v->rep_cv);
    pthread_mutex_destroy(&v->rep_mu);
    pthread_mutex_destroy(&v->client_mu);
    pthread_mutex_destroy(&v->net_mu);
    pthread_mutex_destroy(&v->mu);
}

void fl_vpn_lock_client(fl_vpn *v) { pthread_mutex_lock(&v->client_mu); }
void fl_vpn_unlock_client(fl_vpn *v) { pthread_mutex_unlock(&v->client_mu); }

static void set_state(fl_vpn *v, fl_vpn_state s, const char *err) {
    pthread_mutex_lock(&v->mu);
    v->st.state = s;
    if (err) fl_strlcpy(v->st.error, err, sizeof v->st.error);
    else if (s != FL_VPN_ERROR) v->st.error[0] = 0;
    pthread_mutex_unlock(&v->mu);
}

void fl_vpn_status_get(fl_vpn *v, fl_vpn_status *out) {
    pthread_mutex_lock(&v->mu);
    *out = v->st;
    int up = v->dev_up;
    pthread_mutex_unlock(&v->mu);
    if (up) {
        fl_wg_dev_stats(&v->dev, &out->wg);
        fl_strlcpy(out->proto, out->wg.using_tcp ? "TCP" : "UDP", sizeof out->proto);
    }
    pthread_mutex_lock(&v->mu);
    if (v->proxy) fl_proxy_stats_get(v->proxy, &out->proxy);
    pthread_mutex_unlock(&v->mu);
}

/* ------------------------------------------------------------ plan */

static void add_norm(fl_strlist *l4, fl_strlist *l6, const char *s) {
    char n[96];
    int k = fl_route_normalise(s, n, sizeof n);
    if (k == 4 && l4 && !fl_strlist_has(l4, n)) fl_strlist_add(l4, n);
    if (k == 6 && l6 && !fl_strlist_has(l6, n)) fl_strlist_add(l6, n);
}

void fl_vpn_build_plan(const fl_vpn_node *node, const fl_vpn_peer_cfg *pc, int full, fl_net_plan *plan) {
    memset(plan, 0, sizeof *plan);
    fl_strlcpy(plan->ip, pc->ip, sizeof plan->ip);
    plan->prefix = pc->prefix > 0 ? pc->prefix : 32;
    fl_strlcpy(plan->ipv6, pc->ipv6, sizeof plan->ipv6);
    plan->mtu = pc->mtu > 0 ? pc->mtu : FL_VPN_DEFAULT_MTU;
    plan->full = full;
    fl_strlcpy(plan->endpoint, node->ip ? node->ip : "", sizeof plan->endpoint);
    const fl_strlist *r4 = full ? &pc->route_full : &pc->route_split;
    const fl_strlist *r6 = full ? &pc->v6_full : &pc->v6_split;
    for (int i = 0; i < r4->n; i++) add_norm(&plan->routes4, &plan->routes6, r4->v[i]);
    for (int i = 0; i < r6->n; i++) add_norm(&plan->routes4, &plan->routes6, r6->v[i]);
    if (full) {
        /* a server default route becomes two half-defaults so the original stays */
        int had_default = fl_strlist_has(&plan->routes4, "0.0.0.0/0");
        if (had_default || plan->routes4.n == 0) {
            fl_strlist keep = {0};
            for (int i = 0; i < plan->routes4.n; i++)
                if (strcmp(plan->routes4.v[i], "0.0.0.0/0")) fl_strlist_add(&keep, plan->routes4.v[i]);
            fl_strlist_free(&plan->routes4);
            plan->routes4 = keep;
            if (!fl_strlist_has(&plan->routes4, "0.0.0.0/1")) fl_strlist_add(&plan->routes4, "0.0.0.0/1");
            if (!fl_strlist_has(&plan->routes4, "128.0.0.0/1")) fl_strlist_add(&plan->routes4, "128.0.0.0/1");
        }
    }
    for (int i = 0; i < pc->exclude_route.n; i++) add_norm(&plan->exclude4, NULL, pc->exclude_route.v[i]);
    for (int i = 0; i < pc->dns.n; i++) add_norm(&plan->dns_hosts4, NULL, pc->dns.v[i]);
}

/* ------------------------------------------------- dynamic routes / pushes */

/* DNS answer for a split domain: route its A records into the tunnel
 * (dynamic-domain route learning). Runs on the DNS proxy thread. */
static void dns_learned(void *user, const char *qname, const char *const *ips, int nips) {
    fl_vpn *v = user;
    (void)qname;
    if (v->opts.full) return;   /* everything already goes through the tunnel */
    pthread_mutex_lock(&v->net_mu);
    if (v->net_up) {
        for (int i = 0; i < nips; i++) {
            char route[64], err[128];
            snprintf(route, sizeof route, "%s/32", ips[i]);
            fl_net_add_route(&v->net, &v->opts.runner, route, err, sizeof err);
        }
    }
    pthread_mutex_unlock(&v->net_mu);
}

/* Apply a server-pushed `setting` object from a /vpn/report reply: merge it
 * into the retained peer config and apply routes/DNS/MTU in TUN mode.
 * Search-domain changes apply on the next connect (resolv.conf backup). */
static void apply_pushed_setting(fl_vpn *v, const cJSON *setting) {
    if (!setting || !cJSON_IsObject(setting)) return;
    fl_net_plan plan;
    fl_strlist dns = {0}, split = {0};
    int mtu = 0, mask;
    pthread_mutex_lock(&v->net_mu);
    if (!v->peer_cfg_valid) { pthread_mutex_unlock(&v->net_mu); return; }
    mask = fl_vpn_peer_cfg_merge_setting(&v->peer_cfg, setting);
    if (!mask) { pthread_mutex_unlock(&v->net_mu); return; }
    fl_vpn_build_plan(&v->node, &v->peer_cfg, v->opts.full, &plan);
    for (int i = 0; i < v->peer_cfg.dns.n; i++) fl_strlist_add(&dns, v->peer_cfg.dns.v[i]);
    for (int i = 0; i < v->peer_cfg.dns_split.n; i++) fl_strlist_add(&split, v->peer_cfg.dns_split.v[i]);
    mtu = plan.mtu;
    pthread_mutex_unlock(&v->net_mu);

    if ((mask & FL_VPN_UPDATE_ROUTES) && v->net_up) {
        pthread_mutex_lock(&v->net_mu);
        char err[128];
        for (int i = 0; i < plan.routes4.n; i++)
            fl_net_add_route(&v->net, &v->opts.runner, plan.routes4.v[i], err, sizeof err);
        for (int i = 0; i < plan.routes6.n; i++)
            fl_net_add_route(&v->net, &v->opts.runner, plan.routes6.v[i], err, sizeof err);
        /* remove tunnel routes the server no longer lists (learned /32s are
         * re-added by the next DNS answer) */
        fl_strlist cur4 = {0}, cur6 = {0};
        for (int i = 0; i < v->net.plan.routes4.n; i++) fl_strlist_add(&cur4, v->net.plan.routes4.v[i]);
        for (int i = 0; i < v->net.plan.routes6.n; i++) fl_strlist_add(&cur6, v->net.plan.routes6.v[i]);
        for (int i = 0; i < cur4.n; i++)
            if (!fl_strlist_has(&plan.routes4, cur4.v[i]) && !fl_strlist_has(&plan.dns_hosts4, cur4.v[i]))
                fl_net_remove_route(&v->net, &v->opts.runner, cur4.v[i], err, sizeof err);
        for (int i = 0; i < cur6.n; i++)
            if (!fl_strlist_has(&plan.routes6, cur6.v[i]))
                fl_net_remove_route(&v->net, &v->opts.runner, cur6.v[i], err, sizeof err);
        fl_strlist_free(&cur4);
        fl_strlist_free(&cur6);
        pthread_mutex_unlock(&v->net_mu);
    }
    if ((mask & FL_VPN_UPDATE_DNS) && v->dns.running && dns.n) {
        fl_dns_proxy_stop(&v->dns);
        fl_dns_cfg dc;
        memset(&dc, 0, sizeof dc);
        dc.listen_ip = v->dns_listen_str;
        dc.port = v->dns_port_num ? v->dns_port_num : 53;
        dc.all_to_vpn = v->opts.full || split.n == 0;
        dc.on_learned = dns_learned;
        dc.on_learned_user = v;
        for (int i = 0; i < dns.n; i++) fl_strlist_add(&dc.vpn_dns, dns.v[i]);
        for (int i = 0; i < split.n; i++) fl_strlist_add(&dc.split_domains, split.v[i]);
        for (int i = 0; i < v->dns_local.n; i++) fl_strlist_add(&dc.local_dns, v->dns_local.v[i]);
        char err[160];
        fl_dns_proxy_start(&v->dns, &dc, err, sizeof err);   /* best effort */
        fl_dns_cfg_free(&dc);
    }
    if ((mask & FL_VPN_UPDATE_MTU) && mtu > 0) {
        pthread_mutex_lock(&v->mu);
        v->st.mtu = mtu;
        pthread_mutex_unlock(&v->mu);
        if (v->net_up) fl_cmd_line(&v->opts.runner, "ip link set dev %s mtu %d", FL_TUN_NAME, mtu);
    }
    fl_strlist_free(&dns);
    fl_strlist_free(&split);
    fl_net_plan_free(&plan);
}

/* ------------------------------------------------------------ report thread */

static void *report_thread(void *arg) {
    fl_vpn *v = arg;
    int interval = v->opts.report_interval_ms > 0 ? v->opts.report_interval_ms : 60000;
    pthread_mutex_lock(&v->rep_mu);
    while (!v->rep_stop) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += interval / 1000;
        ts.tv_nsec += (long)(interval % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        while (!v->rep_stop) {
            int rc = pthread_cond_timedwait(&v->rep_cv, &v->rep_mu, &ts);
            if (rc == ETIMEDOUT) break;
        }
        if (v->rep_stop) break;
        pthread_mutex_unlock(&v->rep_mu);
        fl_resp r;
        char ip[64];
        pthread_mutex_lock(&v->mu);
        fl_strlcpy(ip, v->st.ip, sizeof ip);
        pthread_mutex_unlock(&v->mu);
        fl_vpn_lock_client(v);
        int code = fl_api_vpn_report(v->client, &v->node, v->opts.full, v->pub_b64, ip, "100", &r);
        fl_vpn_unlock_client(v);
        if (code == FL_OK) {
            const cJSON *setting = r.data ? cJSON_GetObjectItemCaseSensitive(r.data, "setting") : NULL;
            if (!setting && r.root) setting = cJSON_GetObjectItemCaseSensitive(r.root, "setting");
            apply_pushed_setting(v, setting);
        }
        fl_resp_free(&r);
        if (v->dev_up) fl_wg_dev_send_detect_ping(&v->dev);   /* 0x81 liveness/RTT */
        pthread_mutex_lock(&v->mu);
        if (code == FL_OK) v->st.reports_ok++; else v->st.reports_failed++;
        v->st.last_code = code;
        pthread_mutex_unlock(&v->mu);
        pthread_mutex_lock(&v->rep_mu);
    }
    pthread_mutex_unlock(&v->rep_mu);
    return NULL;
}

static void report_stop(fl_vpn *v) {
    if (!v->rep_running) return;
    pthread_mutex_lock(&v->rep_mu);
    v->rep_stop = 1;
    pthread_cond_broadcast(&v->rep_cv);
    pthread_mutex_unlock(&v->rep_mu);
    pthread_join(v->rep_thread, NULL);
    v->rep_running = 0;
}

/* ------------------------------------------------------------ teardown */

static void teardown(fl_vpn *v) {
    if (v->dev_up) {
        pthread_mutex_lock(&v->mu);
        v->dev_up = 0;
        pthread_mutex_unlock(&v->mu);
        fl_wg_dev_stop(&v->dev);
    }
    if (v->proxy) {
        pthread_mutex_lock(&v->mu);
        fl_proxy *px = v->proxy;
        v->proxy = NULL;
        pthread_mutex_unlock(&v->mu);
        fl_proxy_stop(px);
    }
    if (v->pkt_fd >= 0) { close(v->pkt_fd); v->pkt_fd = -1; }
    if (v->resolv.installed) fl_resolv_restore(&v->resolv);
    free(v->resolv.content);
    v->resolv.content = NULL;
    fl_dns_proxy_stop(&v->dns);
    if (v->peer_cfg_valid) {
        fl_vpn_peer_cfg_free(&v->peer_cfg);
        v->peer_cfg_valid = 0;
    }
    fl_strlist_free(&v->dns_local);
    if (v->net_up) {
        fl_net_down(&v->net, &v->opts.runner);
        v->net_up = 0;
    }
}

/* ------------------------------------------------------------ connect */

static fl_wg_transport *make_tr(fl_vpn *v, int tcp, const fl_upstream *up, char *err, size_t errcap) {
    if (v->opts.make_transport) return v->opts.make_transport(v->opts.transport_user, tcp, v->node.ip, v->node.vpn_port);
    return tcp ? fl_wg_tcp_open_via(v->node.ip, v->node.vpn_port, up, err, errcap)
               : fl_wg_udp_open(v->node.ip, v->node.vpn_port, err, errcap);
}

static int fail(fl_vpn *v, const char *msg) {
    teardown(v);
    set_state(v, FL_VPN_ERROR, msg);
    return -1;
}

int fl_vpn_connect(fl_vpn *v, const fl_vpn_node *node, const fl_vpn_opts *opts) {
    char err[256];
    fl_vpn_disconnect(v);
    node_free(&v->node);
    node_copy(&v->node, node);
    v->opts = *opts;
    v->opts.otp = NULL;          /* not kept */
    pthread_mutex_lock(&v->mu);
    memset(&v->st, 0, sizeof v->st);
    v->st.state = FL_VPN_CONNECTING;
    v->st.full = opts->full;
    v->st.mode = opts->mode;
    fl_strlcpy(v->st.node, node->display_name ? node->display_name : (node->name ? node->name : "?"),
               sizeof v->st.node);
    pthread_mutex_unlock(&v->mu);

    if (!node->ip || !*node->ip || node->api_port <= 0 || node->vpn_port <= 0)
        return fail(v, "gateway has no ip / api_port / vpn_port");

    /* upstream proxy (chaining) */
    fl_upstream up;
    if (fl_upstream_parse(v->client->cfg->upstream_proxy, &up, err, sizeof err)) return fail(v, err);
    pthread_mutex_lock(&v->mu);
    fl_upstream_describe(&up, v->st.upstream, sizeof v->st.upstream);
    pthread_mutex_unlock(&v->mu);

    int proxy_mode = opts->mode == FL_MODE_PROXY;
    if (!opts->skip_priv_check && !proxy_mode) {
        if (opts->tun_fd < 0 && fl_net_check_privileges(err, sizeof err)) return fail(v, err);
        if (!opts->no_dns && fl_dns_check_privileges(opts->resolv_path ? opts->resolv_path : FL_RESOLV_CONF,
                                                     opts->dns_port ? opts->dns_port : 53, err, sizeof err))
            return fail(v, err);
    }

    /* ---- /vpn/ping + /vpn/conn with a fresh keypair */
    uint8_t priv[32], pub[32];
    fl_vpn_peer_cfg pc;
    memset(&pc, 0, sizeof pc);
    fl_resp r;
    int code = FL_ERR_STATE;
    fl_vpn_lock_client(v);
    if (opts->otp && *opts->otp) {
        /* Reference client (3.2.16 desktop store): verify the VPN OTP on the
         * tenant FIRST (POST /api/mfa/code/verify, mfa_scene "vpn"), then
         * connect; the code also travels in /vpn/conn as the Android client
         * sends it. A tenant without the endpoint (HTTP error) is tolerated. */
        int mrc = fl_api_vpn_mfa_verify(v->client, opts->otp, "otp", &r);
        if (mrc != FL_OK && mrc != FL_ERR_HTTP && mrc != FL_ERR_PARSE) {
            snprintf(err, sizeof err, "OTP verification failed (%d): %s", mrc, r.message ? r.message : "");
            fl_resp_free(&r);
            fl_vpn_unlock_client(v);
            pthread_mutex_lock(&v->mu);
            v->st.last_code = mrc;
            pthread_mutex_unlock(&v->mu);
            fl_upstream_wipe(&up);
            return fail(v, err);
        }
        fl_resp_free(&r);
    }
    fl_api_vpn_ping(v->client, node, &r);      /* best effort: sets node cookies on some servers */
    fl_resp_free(&r);
    for (int attempt = 0; attempt < 3; attempt++) {
        if (opts->wg_rand) {
            opts->wg_rand(opts->wg_rand_user, priv, 32);
            priv[0] &= 248; priv[31] = (uint8_t)((priv[31] & 127) | 64);
            if (fl_x25519_public(priv, pub)) { fl_vpn_unlock_client(v); return fail(v, "key generation failed"); }
        } else if (fl_x25519_keygen(priv, pub)) {
            fl_vpn_unlock_client(v);
            return fail(v, "key generation failed");
        }
        char *b64 = fl_base64_encode(pub, 32);
        fl_strlcpy(v->pub_b64, b64 ? b64 : "", sizeof v->pub_b64);
        free(b64);
        fl_vpn_conn_req rq = { opts->full, opts->not_auto, opts->export_id, v->pub_b64, opts->otp, v->sign_token };
        code = fl_api_vpn_conn(v->client, node, &rq, &pc, &r);
        if (code == FL_OK && pc.sign_token) fl_strlcpy(v->sign_token, pc.sign_token, sizeof v->sign_token);
        if (code == FL_CODE_VPN_PUBKEY_DUP) { fl_resp_free(&r); continue; }   /* regenerate and retry */
        break;
    }
    fl_vpn_unlock_client(v);
    pthread_mutex_lock(&v->mu);
    v->st.last_code = code;
    pthread_mutex_unlock(&v->mu);
    if (code != FL_OK) {
        if (code == FL_CODE_VPN_NEEDS_MFA) snprintf(err, sizeof err, "the gateway asks for an OTP / MFA code (3002)");
        else snprintf(err, sizeof err, "/vpn/conn failed (%d): %s", code, r.message ? r.message : "");
        fl_resp_free(&r);
        fl_secure_zero(priv, sizeof priv);
        fl_vpn_peer_cfg_free(&pc);
        fl_upstream_wipe(&up);
        return fail(v, err);
    }
    fl_resp_free(&r);

    /* ---- network */
    fl_net_plan plan;
    fl_vpn_build_plan(node, &pc, opts->full, &plan);
    fl_gateway gw;
    memset(&gw, 0, sizeof gw);
    if (opts->gateway) gw = *opts->gateway;
    else fl_read_default_gateway(&gw);
    pthread_mutex_lock(&v->mu);
    fl_strlcpy(v->st.ip, plan.ip, sizeof v->st.ip);
    fl_strlcpy(v->st.ipv6, plan.ipv6, sizeof v->st.ipv6);
    v->st.prefix = plan.prefix;
    v->st.mtu = plan.mtu;
    fl_strlcpy(v->st.identifier, fl_wg_identifier_for(pc.protocol_version), sizeof v->st.identifier);
    pthread_mutex_unlock(&v->mu);
    int data_fd;
    if (proxy_mode) {
        /* user-space stack on a packet socketpair instead of a kernel TUN */
        int sp[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp)) {
            snprintf(err, sizeof err, "socketpair: %s", strerror(errno));
            fl_net_plan_free(&plan);
            fl_secure_zero(priv, sizeof priv);
            fl_vpn_peer_cfg_free(&pc);
            fl_upstream_wipe(&up);
            return fail(v, err);
        }
        int sz = 1 << 20;
        setsockopt(sp[0], SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
        setsockopt(sp[1], SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
        v->pkt_fd = sp[0];
        fl_proxy_cfg pcfg;
        memset(&pcfg, 0, sizeof pcfg);
        pcfg.listen_ip = opts->proxy_listen;
        pcfg.port = opts->proxy_port;
        struct in_addr ia;
        pcfg.tun_ip = inet_pton(AF_INET, plan.ip, &ia) == 1 ? ntohl(ia.s_addr) : 0;
        pcfg.mtu = plan.mtu;
        pcfg.full = opts->full;
        pcfg.direct = opts->proxy_direct;
        for (int i = 0; i < plan.routes4.n; i++) fl_strlist_add(&pcfg.routes4, plan.routes4.v[i]);
        for (int i = 0; i < plan.routes6.n; i++) fl_strlist_add(&pcfg.routes6, plan.routes6.v[i]);
        {   /* plan.ipv6 is "addr/len"; the proxy wants the bare address */
            char a6[80];
            fl_strlcpy(a6, plan.ipv6, sizeof a6);
            char *sl = strchr(a6, '/');
            if (sl) *sl = 0;
            pcfg.has_tun_ip6 = *a6 && inet_pton(AF_INET6, a6, pcfg.tun_ip6) == 1;
        }
        for (int i = 0; i < pc.dns.n; i++)
            fl_strlist_add(strchr(pc.dns.v[i], ':') ? &pcfg.vpn_dns6 : &pcfg.vpn_dns, pc.dns.v[i]);
        for (int i = 0; i < pc.dns_split.n; i++) fl_strlist_add(&pcfg.split_domains, pc.dns_split.v[i]);
        fl_net_plan_free(&plan);
        fl_proxy *px = pcfg.tun_ip ? fl_proxy_start(&pcfg, sp[1], err, sizeof err) : NULL;
        if (!pcfg.tun_ip) { close(sp[1]); snprintf(err, sizeof err, "gateway gave no usable IPv4 address"); }
        fl_proxy_cfg_free(&pcfg);
        if (!px) {
            fl_secure_zero(priv, sizeof priv);
            fl_vpn_peer_cfg_free(&pc);
            fl_upstream_wipe(&up);
            return fail(v, err);
        }
        pthread_mutex_lock(&v->mu);
        v->proxy = px;
        v->st.proxy_port = fl_proxy_port(px);
        fl_strlcpy(v->st.proxy_listen, opts->proxy_listen && *opts->proxy_listen ? opts->proxy_listen : "127.0.0.1",
                   sizeof v->st.proxy_listen);
        pthread_mutex_unlock(&v->mu);
        data_fd = v->pkt_fd;
    } else {
        if (fl_net_up(&v->net, &plan, &gw, &v->opts.runner, opts->tun_fd, err, sizeof err)) {
            fl_net_plan_free(&plan);
            fl_secure_zero(priv, sizeof priv);
            fl_vpn_peer_cfg_free(&pc);
            return fail(v, err);
        }
        v->net_up = 1;
        fl_net_plan_free(&plan);

        /* ---- DNS */
        if (!opts->no_dns && pc.dns.n) {
            const char *rpath = opts->resolv_path ? opts->resolv_path : FL_RESOLV_CONF;
            const char *listen = opts->dns_listen ? opts->dns_listen : "127.0.0.1";
            fl_dns_cfg dc;
            memset(&dc, 0, sizeof dc);
            dc.listen_ip = listen;
            dc.port = opts->dns_port ? opts->dns_port : 53;
            dc.all_to_vpn = opts->full || pc.dns_split.n == 0;
            dc.on_learned = dns_learned;
            dc.on_learned_user = v;
            fl_strlcpy(v->dns_listen_str, listen, sizeof v->dns_listen_str);
            v->dns_port_num = dc.port;
            v->dns_all_to_vpn = dc.all_to_vpn;
            fl_strlist_free(&v->dns_local);
            for (int i = 0; i < pc.dns.n; i++) fl_strlist_add(&dc.vpn_dns, pc.dns.v[i]);
            for (int i = 0; i < pc.dns_split.n; i++) fl_strlist_add(&dc.split_domains, pc.dns_split.v[i]);
            size_t len = 0;
            FILE *f = fopen(rpath, "rb");
            if (f) {
                char buf[8192];
                len = fread(buf, 1, sizeof buf - 1, f);
                buf[len] = 0;
                fclose(f);
                fl_strlist orig = {0};
                fl_resolv_parse_nameservers(buf, &orig);
                for (int i = 0; i < orig.n; i++)
                    if (strcmp(orig.v[i], listen)) {
                        fl_strlist_add(&dc.local_dns, orig.v[i]);
                        fl_strlist_add(&v->dns_local, orig.v[i]);
                    }
                fl_strlist_free(&orig);
            }
            int drc = fl_dns_proxy_start(&v->dns, &dc, err, sizeof err);
            fl_dns_cfg_free(&dc);
            if (drc) { fl_secure_zero(priv, sizeof priv); fl_vpn_peer_cfg_free(&pc); return fail(v, err); }
            fl_strlist lst = {0};
            fl_strlist_add(&lst, listen);
            drc = fl_resolv_install(&v->resolv, rpath, &lst, &pc.search_domain, err, sizeof err);
            fl_strlist_free(&lst);
            if (drc) { fl_secure_zero(priv, sizeof priv); fl_vpn_peer_cfg_free(&pc); return fail(v, err); }
        }
        data_fd = v->net.tun_fd;
    }

    /* ---- WireGuard */
    int proto = opts->protocol >= 0 ? opts->protocol : node->protocol_mode;
    if (proto < 0 || proto > 2) proto = FL_WG_PROTO_UDP;
    if (up.scheme != FL_UP_NONE && proto != FL_WG_PROTO_TCP) {
        /* UDP cannot go through the upstream proxy (no UDP ASSOCIATE): use
         * WireGuard-over-TCP. [U] whether the gateway's vpn_port accepts TCP
         * when the node is configured for UDP is a live-gateway question. */
        proto = FL_WG_PROTO_TCP;
        pthread_mutex_lock(&v->mu);
        v->st.forced_tcp = 1;
        pthread_mutex_unlock(&v->mu);
    }
    fl_wg_transport *udp = NULL, *tcp = NULL;
    err[0] = 0;
    if (proto != FL_WG_PROTO_TCP) udp = make_tr(v, 0, &up, err, sizeof err);
    if (proto != FL_WG_PROTO_UDP) tcp = make_tr(v, 1, &up, err, sizeof err);
    fl_upstream_wipe(&up);
    if ((proto == FL_WG_PROTO_UDP && !udp) || (proto == FL_WG_PROTO_TCP && !tcp) || (!udp && !tcp)) {
        fl_wg_transport_destroy(udp);
        fl_wg_transport_destroy(tcp);
        fl_secure_zero(priv, sizeof priv);
        fl_vpn_peer_cfg_free(&pc);
        return fail(v, err[0] ? err : "cannot open the WireGuard transport");
    }
    fl_wg_peer peer;
    memset(&peer, 0, sizeof peer);
    peer.rand_fn = opts->wg_rand;
    peer.rand_user = opts->wg_rand_user;
    int prc = fl_wg_peer_init(&peer, priv, pc.server_pub, pc.has_psk ? pc.psk : NULL,
                              fl_wg_identifier_for(pc.protocol_version));
    fl_secure_zero(priv, sizeof priv);
    if (prc || fl_wg_dev_start(&v->dev, &peer, data_fd, udp, tcp, (fl_wg_proto)proto)) {
        fl_wg_peer_wipe(&peer);
        fl_wg_transport_destroy(udp);
        fl_wg_transport_destroy(tcp);
        fl_vpn_peer_cfg_free(&pc);
        return fail(v, "cannot start the WireGuard data plane");
    }
    v->peer_cfg = pc;            /* retained for server-pushed updates */
    v->peer_cfg_valid = 1;
    memset(&pc, 0, sizeof pc);
    fl_wg_peer_wipe(&peer);
    pthread_mutex_lock(&v->mu);
    v->dev_up = 1;
    pthread_mutex_unlock(&v->mu);

    int hs_timeout = opts->handshake_timeout_ms > 0 ? opts->handshake_timeout_ms
                                                    : (proto == FL_WG_PROTO_AUTO ? 12000 : 6000);
    if (!fl_wg_dev_wait_handshake(&v->dev, hs_timeout)) {
        fl_wg_stats s;
        fl_wg_dev_stats(&v->dev, &s);
        snprintf(err, sizeof err, "WireGuard handshake timeout after %d s%s%s", hs_timeout / 1000,
                 s.error[0] ? ": " : "", s.error);
        /* tell the node we are gone (best effort) */
        fl_vpn_lock_client(v);
        fl_api_vpn_report(v->client, &v->node, opts->full, v->pub_b64, v->st.ip, "101", &r);
        fl_vpn_unlock_client(v);
        fl_resp_free(&r);
        return fail(v, err);
    }

    /* ---- connected */
    fl_wg_dev_send_detect_ping(&v->dev);
    v->rep_stop = 0;
    if (pthread_create(&v->rep_thread, NULL, report_thread, v) == 0) v->rep_running = 1;
    pthread_mutex_lock(&v->mu);
    v->st.state = FL_VPN_CONNECTED;
    v->st.connected_unix = (long long)time(NULL);
    v->st.error[0] = 0;
    pthread_mutex_unlock(&v->mu);
    return 0;
}

void fl_vpn_disconnect(fl_vpn *v) {
    pthread_mutex_lock(&v->mu);
    fl_vpn_state s = v->st.state;
    pthread_mutex_unlock(&v->mu);
    int active = v->dev_up || v->net_up || v->dns.running || v->resolv.installed || v->rep_running || v->proxy ||
                 v->pkt_fd >= 0;
    if (!active) {
        if (s == FL_VPN_CONNECTED || s == FL_VPN_CONNECTING || s == FL_VPN_DISCONNECTING)
            set_state(v, FL_VPN_DISCONNECTED, NULL);
        return;
    }
    set_state(v, FL_VPN_DISCONNECTING, NULL);
    report_stop(v);
    if (s == FL_VPN_CONNECTED) {
        fl_resp r;
        char ip[64];
        pthread_mutex_lock(&v->mu);
        fl_strlcpy(ip, v->st.ip, sizeof ip);
        pthread_mutex_unlock(&v->mu);
        fl_vpn_lock_client(v);
        fl_api_vpn_report(v->client, &v->node, v->opts.full, v->pub_b64, ip, "101", &r);
        fl_vpn_unlock_client(v);
        fl_resp_free(&r);
    }
    teardown(v);
    set_state(v, FL_VPN_DISCONNECTED, NULL);
}
