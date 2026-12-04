/* fl_vpn_api.h - VPN node endpoints (SPEC_VPN.md §2.2 V3, V5, V6).
 *
 * All requests go to https://<node ip>:<api_port> through fl_api_call with
 * FL_HOST_NODE: same Windows-spoofed decoration (base query, UA), the tenant
 * cookie jar, jwt-token = cookie vpn-token, and a Sign header per the signing
 * rules (local default for /vpn/conn: mask 542).
 *
 * The client never sends `smac` (the MAC of the real default interface would
 * be real machine information); the spec lists it as omitted when unavailable. */
#ifndef FL_VPN_API_H
#define FL_VPN_API_H

#include <stdint.h>

#include "fl_api.h"
#include "fl_netcfg.h"

#define FL_CODE_VPN_PUBKEY_DUP 1010

/* "https://<ip>:<api_port><path>", IPv6 bracketed (malloc'd) */
char *fl_vpn_node_url(const fl_vpn_node *n, const char *path);

/* mode strings sent in /vpn/conn and /vpn/report ([I] "Split" / "Full") */
const char *fl_vpn_mode_str(int full);

typedef struct fl_vpn_conn_req {
    int full;                 /* 0 Split, 1 Full */
    int not_auto;             /* user picked the node */
    int export_id;            /* 0 = default egress */
    const char *public_key;   /* base64 of the client X25519 public key */
    const char *otp;          /* only sent when non-empty */
    const char *sign_token;   /* previous /vpn/conn data.sign_token, "" on a first connect */
} fl_vpn_conn_req;

/* parsed /vpn/conn data (VPNNodeConfig + VPNSetting) */
typedef struct fl_vpn_peer_cfg {
    char ip[64];
    int prefix;               /* from ip_mask; 32 when absent */
    char ipv6[80];
    uint8_t server_pub[32];
    uint8_t psk[32];
    int has_psk;
    char protocol_version[16];
    char *sign_token;
    int mtu;                  /* 0 when absent */
    fl_strlist dns;           /* vpn_dns, vpn_dns_backup */
    fl_strlist dns_split;     /* vpn_dns_domain_split */
    fl_strlist route_split, route_full, v6_split, v6_full;
    fl_strlist exclude_route; /* exclude_route + vpn_global_exclude.ips */
    fl_strlist search_domain;
} fl_vpn_peer_cfg;

void fl_vpn_peer_cfg_free(fl_vpn_peer_cfg *p);
/* parse a /vpn/conn `data` object; 0 ok, -1 when required fields are missing */
int  fl_vpn_peer_cfg_parse(const cJSON *data, fl_vpn_peer_cfg *out, char *err, size_t errcap);

/* Server-pushed setting updates (e.g. a `setting` object arriving after
 * connect, in a report reply): merge the known setting keys into an existing
 * peer config. Only keys actually present replace the old values; unknown
 * keys are ignored, so no wire format is invented here. Returns a bitmask
 * of what changed. The caller applies the result (routes via
 * fl_net_add_route/fl_net_remove_route, DNS by restarting the proxy). */
enum {
    FL_VPN_UPDATE_MTU    = 1 << 0,
    FL_VPN_UPDATE_DNS    = 1 << 1,   /* dns and/or dns_split */
    FL_VPN_UPDATE_ROUTES = 1 << 2,   /* route_split/full, v6_*, exclude_route */
    FL_VPN_UPDATE_SEARCH = 1 << 3    /* search_domain */
};
int fl_vpn_peer_cfg_merge_setting(fl_vpn_peer_cfg *p, const cJSON *setting);

/* GET <node>/vpn/ping (keeps node cookies) */
int fl_api_vpn_ping(fl_client *c, const fl_vpn_node *n, fl_resp *out);
/* POST <node>/vpn/conn?<base> {mode, public_key, otp?, export_id, sign_token, not_auto}
 * (body shape of the Android 3.2.16 client per the user's reference client).
 * On FL_OK and parsable data fills *cfg (may be NULL). */
int fl_api_vpn_conn(fl_client *c, const fl_vpn_node *n, const fl_vpn_conn_req *rq, fl_vpn_peer_cfg *cfg,
                    fl_resp *out);
/* POST <node>/vpn/report {mode, public_key, ip, type}; type "100" alive, "101" disconnect */
int fl_api_vpn_report(fl_client *c, const fl_vpn_node *n, int full, const char *public_key, const char *ip,
                      const char *type, fl_resp *out);

#endif
