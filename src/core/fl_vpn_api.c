/* fl_vpn_api.c - see fl_vpn_api.h */
#include "fl_vpn_api.h"
#include "fl_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char *fl_vpn_node_url(const fl_vpn_node *n, const char *path) {
    fl_buf b = {0};
    const char *ip = n->ip ? n->ip : "";
    if (strchr(ip, ':')) fl_buf_printf(&b, "https://[%s]:%d%s", ip, n->api_port, path);
    else fl_buf_printf(&b, "https://%s:%d%s", ip, n->api_port, path);
    return fl_buf_steal(&b);
}

const char *fl_vpn_mode_str(int full) { return full ? "Full" : "Split"; }

void fl_vpn_peer_cfg_free(fl_vpn_peer_cfg *p) {
    free(p->sign_token);
    fl_strlist_free(&p->dns);
    fl_strlist_free(&p->dns_split);
    fl_strlist_free(&p->route_split);
    fl_strlist_free(&p->route_full);
    fl_strlist_free(&p->v6_split);
    fl_strlist_free(&p->v6_full);
    fl_strlist_free(&p->exclude_route);
    fl_strlist_free(&p->search_domain);
    fl_secure_zero(p, sizeof *p);
}

/* array of strings, or one comma/space separated string */
static void add_list(fl_strlist *l, const cJSON *v) {
    if (cJSON_IsArray(v)) {
        const cJSON *it;
        cJSON_ArrayForEach(it, v) if (cJSON_IsString(it) && *it->valuestring && !fl_strlist_has(l, it->valuestring))
            fl_strlist_add(l, it->valuestring);
    } else if (cJSON_IsString(v) && *v->valuestring) {
        char *dup = fl_strdup(v->valuestring);
        for (char *t = strtok(dup, ", ;"); t; t = strtok(NULL, ", ;"))
            if (!fl_strlist_has(l, t)) fl_strlist_add(l, t);
        free(dup);
    }
}

static int key32(const char *b64, uint8_t out[32]) {
    uint8_t tmp[64];
    long n = b64 ? fl_base64_decode(b64, tmp, sizeof tmp) : -1;
    if (n != 32) return -1;
    memcpy(out, tmp, 32);
    return 0;
}

int fl_vpn_peer_cfg_parse(const cJSON *d, fl_vpn_peer_cfg *o, char *err, size_t errcap) {
    memset(o, 0, sizeof *o);
    if (!cJSON_IsObject(d)) { snprintf(err, errcap, "/vpn/conn returned no data"); return -1; }
    const char *ip = fl_json_str(d, "ip");
    if (!ip || !*ip) { snprintf(err, errcap, "/vpn/conn: no client ip"); return -1; }
    fl_strlcpy(o->ip, ip, sizeof o->ip);
    char *slash = strchr(o->ip, '/');          /* tolerate "10.0.0.2/24" */
    o->prefix = 32;
    if (slash) { *slash = 0; int p = fl_mask_to_prefix(slash + 1); if (p >= 0) o->prefix = p; }
    const cJSON *m = cJSON_GetObjectItemCaseSensitive(d, "ip_mask");
    if (cJSON_IsNumber(m) && m->valueint >= 0 && m->valueint <= 32) o->prefix = m->valueint;
    else if (cJSON_IsString(m) && *m->valuestring) { int p = fl_mask_to_prefix(m->valuestring); if (p >= 0) o->prefix = p; }
    const char *v6 = fl_json_str(d, "ipv6");
    if (v6) fl_strlcpy(o->ipv6, v6, sizeof o->ipv6);
    if (key32(fl_json_str(d, "public_key"), o->server_pub)) {
        snprintf(err, errcap, "/vpn/conn: missing or bad server public_key");
        return -1;
    }
    const char *psk = fl_json_str(d, "preshared_key");
    if (psk && *psk) {
        if (key32(psk, o->psk)) { snprintf(err, errcap, "/vpn/conn: bad preshared_key"); return -1; }
        o->has_psk = 1;
    }
    const char *pv = fl_json_str(d, "protocol_version");
    fl_strlcpy(o->protocol_version, pv ? pv : "", sizeof o->protocol_version);
    if (fl_json_str(d, "sign_token")) o->sign_token = fl_strdup(fl_json_str(d, "sign_token"));

    const cJSON *s = cJSON_GetObjectItemCaseSensitive(d, "setting");
    if (!cJSON_IsObject(s)) s = d;             /* tolerate flattened settings (corplink-rs era) */
    o->mtu = fl_json_int(s, "vpn_mtu", 0);
    add_list(&o->dns, cJSON_GetObjectItemCaseSensitive(s, "vpn_dns"));
    add_list(&o->dns, cJSON_GetObjectItemCaseSensitive(s, "vpn_dns_backup"));
    add_list(&o->dns_split, cJSON_GetObjectItemCaseSensitive(s, "vpn_dns_domain_split"));
    add_list(&o->route_split, cJSON_GetObjectItemCaseSensitive(s, "vpn_route_split"));
    add_list(&o->route_full, cJSON_GetObjectItemCaseSensitive(s, "vpn_route_full"));
    add_list(&o->v6_split, cJSON_GetObjectItemCaseSensitive(s, "v6_route_split"));
    add_list(&o->v6_full, cJSON_GetObjectItemCaseSensitive(s, "v6_route_full"));
    add_list(&o->exclude_route, cJSON_GetObjectItemCaseSensitive(s, "exclude_route"));
    const cJSON *ge = cJSON_GetObjectItemCaseSensitive(s, "vpn_global_exclude");
    if (cJSON_IsObject(ge)) add_list(&o->exclude_route, cJSON_GetObjectItemCaseSensitive(ge, "ips"));
    add_list(&o->search_domain, cJSON_GetObjectItemCaseSensitive(s, "search_domain"));
    return 0;
}

static int replace_list(fl_strlist *l, const cJSON *s, const char *key) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(s, key);
    if (!v) return 0;
    fl_strlist_free(l);
    add_list(l, v);
    return 1;
}

int fl_vpn_peer_cfg_merge_setting(fl_vpn_peer_cfg *p, const cJSON *s) {
    if (!p || !cJSON_IsObject(s)) return 0;
    int changed = 0;
    const cJSON *mtu = cJSON_GetObjectItemCaseSensitive(s, "vpn_mtu");
    if (mtu) {
        int v = fl_json_int(s, "vpn_mtu", 0);
        if (v > 0 && v != p->mtu) { p->mtu = v; changed |= FL_VPN_UPDATE_MTU; }
    }
    if (cJSON_GetObjectItemCaseSensitive(s, "vpn_dns") ||
        cJSON_GetObjectItemCaseSensitive(s, "vpn_dns_backup")) {
        fl_strlist_free(&p->dns);
        add_list(&p->dns, cJSON_GetObjectItemCaseSensitive(s, "vpn_dns"));
        add_list(&p->dns, cJSON_GetObjectItemCaseSensitive(s, "vpn_dns_backup"));
        changed |= FL_VPN_UPDATE_DNS;
    }
    if (replace_list(&p->dns_split, s, "vpn_dns_domain_split")) changed |= FL_VPN_UPDATE_DNS;
    int routes = 0;
    routes |= replace_list(&p->route_split, s, "vpn_route_split");
    routes |= replace_list(&p->route_full, s, "vpn_route_full");
    routes |= replace_list(&p->v6_split, s, "v6_route_split");
    routes |= replace_list(&p->v6_full, s, "v6_route_full");
    if (cJSON_GetObjectItemCaseSensitive(s, "exclude_route") ||
        cJSON_GetObjectItemCaseSensitive(s, "vpn_global_exclude")) {
        fl_strlist_free(&p->exclude_route);
        add_list(&p->exclude_route, cJSON_GetObjectItemCaseSensitive(s, "exclude_route"));
        const cJSON *ge = cJSON_GetObjectItemCaseSensitive(s, "vpn_global_exclude");
        if (cJSON_IsObject(ge)) add_list(&p->exclude_route, cJSON_GetObjectItemCaseSensitive(ge, "ips"));
        routes = 1;
    }
    if (routes) changed |= FL_VPN_UPDATE_ROUTES;
    if (replace_list(&p->search_domain, s, "search_domain")) changed |= FL_VPN_UPDATE_SEARCH;
    return changed;
}

int fl_api_vpn_ping(fl_client *c, const fl_vpn_node *n, fl_resp *out) {
    char *url = fl_vpn_node_url(n, "/vpn/ping");
    int rc = fl_api_call(c, "GET", FL_HOST_NODE, url, NULL, 0, NULL, out);
    free(url);
    return rc;
}

int fl_api_vpn_conn(fl_client *c, const fl_vpn_node *n, const fl_vpn_conn_req *rq, fl_vpn_peer_cfg *cfg,
                    fl_resp *out) {
    /* key order as the reference client sends it */
    cJSON *b = cJSON_CreateObject();
    cJSON_AddStringToObject(b, "mode", fl_vpn_mode_str(rq->full));
    cJSON_AddStringToObject(b, "public_key", rq->public_key ? rq->public_key : "");
    if (rq->otp && *rq->otp) cJSON_AddStringToObject(b, "otp", rq->otp);
    cJSON_AddNumberToObject(b, "export_id", rq->export_id);
    cJSON_AddStringToObject(b, "sign_token", rq->sign_token ? rq->sign_token : "");
    cJSON_AddBoolToObject(b, "not_auto", rq->not_auto ? 1 : 0);
    char *url = fl_vpn_node_url(n, "/vpn/conn");
    int rc = fl_api_call(c, "POST", FL_HOST_NODE, url, NULL, 0, b, out);
    free(url);
    cJSON_Delete(b);
    if (rc == FL_OK && cfg) {
        char err[160];
        if (fl_vpn_peer_cfg_parse(out->data, cfg, err, sizeof err)) {
            out->code = rc = FL_ERR_PARSE;
            fl_set_str(&out->message, err);
        }
    }
    return rc;
}

int fl_api_vpn_report(fl_client *c, const fl_vpn_node *n, int full, const char *public_key, const char *ip,
                      const char *type, fl_resp *out) {
    cJSON *b = cJSON_CreateObject();
    cJSON_AddStringToObject(b, "mode", fl_vpn_mode_str(full));
    cJSON_AddStringToObject(b, "public_key", public_key ? public_key : "");
    cJSON_AddStringToObject(b, "ip", ip ? ip : "");
    cJSON_AddStringToObject(b, "type", type);
    char *url = fl_vpn_node_url(n, "/vpn/report");
    int rc = fl_api_call(c, "POST", FL_HOST_NODE, url, NULL, 0, b, out);
    free(url);
    cJSON_Delete(b);
    return rc;
}
