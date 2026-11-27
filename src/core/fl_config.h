/* fl_config.h - persisted client state:
 *   $XDG_CONFIG_HOME/corplink-c/config.json  (dir 0700, file 0600)
 * holds the company code, the activated tenant info (/api/match), the
 * random device identity, the spoofed Windows identity overrides, the
 * signing rules and the session cookie jar (csrf-token, jwt-token,
 * vpn-token, device_id, ...). No password is ever stored. */
#ifndef FL_CONFIG_H
#define FL_CONFIG_H

#include <stdint.h>
#include "fl_http.h"

typedef struct fl_company {
    char *code;               /* corp code as entered (without "/unit") */
    char *unit_union_id;      /* part after '/' in "<code>/<unit>" */
    char *name, *en_name, *zh_name;
    char *domain;             /* e.g. https://vpn.example.com */
    int enable_self_signed;
    char *self_signed_cert;   /* PEM CA trusted for the tenant */
    int enable_public_key;
    char *public_key;         /* pin material; format [U] */
    char *tenant_type;
    int enable_backup_domain;
    char *backup_domain;
    int spa_port;
    int enable_spa;
} fl_company;

/* Spoofed identity. `os` SELECTS the profile ("windows" default, "macos",
 * "android"; fl_spoof.h); every other non-NULL field overrides that
 * profile's value. NULL fields fall back to the profile. */
typedef struct fl_spoof_cfg {
    char *os;
    char *app_version, *build_number, *client_source;
    char *os_version, *os_release, *os_version_patch, *brand, *model, *soc, *language;
    char *ua_platform, *ua_os_name, *ua_app_version;
} fl_spoof_cfg;

/* how the tunnel is exposed (config "vpn_mode") */
typedef enum fl_vpn_mode {
    FL_MODE_TUN = 0,     /* "tun": kernel TUN + routes + DNS (needs root) */
    FL_MODE_PROXY        /* "proxy": local SOCKS5/HTTP proxy, userspace TCP/IP, no root */
} fl_vpn_mode;

#define FL_PROXY_DEFAULT_PORT 1080

typedef struct fl_sign_rule {
    char *url;                /* path, or prefix ending in '*' */
    uint64_t mask;            /* signing_input_params */
    int enable;
} fl_sign_rule;

typedef struct fl_config {
    char *path;               /* config file path */
    fl_company company;
    char *device_id;          /* 32 lower-hex chars, random, stable */
    char *device_name;        /* DESKTOP-XXXXXXX, random, stable */
    char *last_account;
    char *last_account_type;
    char *match_url;          /* override discovery URL (default isealsuite, fallback volcengine) */
    char *sign_secret;        /* optional signing root secret (raw text), see README */
    int insecure_nodes;       /* opt-in: skip TLS peer verification for VPN nodes */
    int logged_in;
    fl_spoof_cfg spoof;
    char *device_name_os;     /* profile id device_name was generated for */
    /* phase F3 */
    char *upstream_proxy;     /* "socks5://[user:pass@]host:port" or "http://..." (chaining), NULL = direct */
    int vpn_mode;             /* fl_vpn_mode */
    char *proxy_listen;       /* proxy mode listen address, default 127.0.0.1 */
    int proxy_port;           /* proxy mode port, default 1080 */
    int proxy_direct;         /* proxy mode, Split: non-VPN destinations go direct (default 1) */
    fl_sign_rule *rules;      /* server rules from signing_config (empty -> local defaults) */
    int rule_count;
    int server_signing_enabled; /* -1 unknown, 0 off, 1 on */
    long long server_time_offset; /* server - local seconds, from Date headers */
    fl_cookie_jar jar;
} fl_config;

/* resolved spoof values (config override or the selected profile's value).
 * Keys: os, os_version, os_release, os_version_patch, brand, model, soc,
 * language, build_number, app_version, client_source, ua_platform,
 * ua_os_name, ua_app_version. */
const char *fl_spoof_get(const fl_config *c, const char *key);
/* the selected profile (spoof.os) */
int fl_config_os(const fl_config *c);   /* fl_os_kind */
/* select a profile: stores spoof.os and regenerates a device_name that was
 * generated for another profile (device_id is kept). Returns 1 if changed. */
int fl_config_set_os(fl_config *c, int kind);
const char *fl_vpn_mode_name(int mode);   /* "tun" / "proxy" */

/* $XDG_CONFIG_HOME/corplink-c/config.json, or ~/.config/... ; malloc'd */
char *fl_config_default_path(void);
void fl_config_init(fl_config *c);
void fl_config_free(fl_config *c);
/* load path (NULL -> default). A missing file is fine (fresh config). 0 ok. */
int  fl_config_load(fl_config *c, const char *path, char *err, size_t errcap);
/* atomic write (tmp + rename), creates the dir 0700, file 0600 */
int  fl_config_save(const fl_config *c, char *err, size_t errcap);
/* generate device_id / device_name if missing; returns 1 if it changed anything */
int  fl_config_ensure_device(fl_config *c);
void fl_company_free(fl_company *co);
/* forget session (cookies, logged_in) but keep tenant + device */
void fl_config_clear_session(fl_config *c);
void fl_config_set_rules(fl_config *c, const fl_sign_rule *rules, int n);

#endif
