/* fl_vpn.h - one VPN connection, end to end (SPEC_VPN.md §7):
 *
 *   connect:  privilege check -> GET /vpn/ping -> fresh X25519 keypair ->
 *             POST /vpn/conn (signed; 1010 = key duplicate -> new key, retry) ->
 *             TUN "utun" + address + MTU + routes -> DNS proxy + resolv.conf ->
 *             WireGuard data plane (UDP / TCP / AUTO) -> wait for the handshake
 *             (6 s, 12 s in AUTO) -> /vpn/report type 100 every 60 s
 *   disconnect: stop reports -> /vpn/report type 101 -> stop data plane ->
 *             restore resolv.conf -> stop DNS proxy -> remove routes/addresses,
 *             close the TUN
 *
 * fl_vpn_connect / fl_vpn_disconnect block (run them on a worker thread);
 * fl_vpn_status never blocks on the network and is safe from the UI thread.
 *
 * The fl_client is shared with the UI: the report thread takes
 * fl_vpn_lock_client() around its calls, and any other code that uses the
 * same fl_client while a VPN object exists must take it too.
 *
 * PROXY MODE (F3, opts.mode = FL_MODE_PROXY): no TUN, routes, DNS proxy or
 * resolv.conf. The WireGuard device gets one end of a SOCK_SEQPACKET
 * socketpair as its "TUN"; a user-space TCP/IP stack on the other end serves
 * a local SOCKS5/HTTP proxy (fl_proxy.h). Needs no privileges.
 *
 * UPSTREAM PROXY (F3, config upstream_proxy): node HTTPS and the
 *  WireGuard TCP transport go through it; UDP and AUTO are forced to TCP.
 *
 * PRIVILEGES for a real TUN-mode connect: root, or CAP_NET_ADMIN (TUN/addresses/routes)
 * + CAP_NET_BIND_SERVICE (DNS on :53) + write access to /etc (resolv.conf).
 * The checks run first and fail with a clear message. The test hooks in
 * fl_vpn_opts replace every privileged piece. */
#ifndef FL_VPN_H
#define FL_VPN_H

#include <pthread.h>

#include "fl_api.h"
#include "fl_dns.h"
#include "fl_netcfg.h"
#include "fl_proxy.h"
#include "fl_vpn_api.h"
#include "fl_wg_dev.h"

typedef enum fl_vpn_state {
    FL_VPN_DISCONNECTED = 0,
    FL_VPN_CONNECTING,
    FL_VPN_CONNECTED,
    FL_VPN_DISCONNECTING,
    FL_VPN_ERROR
} fl_vpn_state;

const char *fl_vpn_state_str(fl_vpn_state s);

typedef fl_wg_transport *(*fl_vpn_transport_fn)(void *user, int tcp, const char *host, int port);

typedef struct fl_vpn_opts {
    int mode;                 /* FL_MODE_TUN (kernel TUN, root) or FL_MODE_PROXY (local SOCKS5/HTTP, no root) */
    const char *proxy_listen; /* proxy mode: NULL -> 127.0.0.1 */
    int proxy_port;           /* proxy mode: 0 -> ephemeral (tests); the UI passes the config value */
    int proxy_direct;         /* proxy mode, Split: non-VPN destinations go direct */
    int full;                 /* 0 Split, 1 Full */
    int protocol;             /* -1 = node's protocol_mode; else fl_wg_proto */
    const char *otp;          /* MFA code for /vpn/conn (after a 3002 answer) */
    int export_id;
    int not_auto;             /* 1: the user picked this gateway */

    /* --- hooks (tests / unusual setups). Zero values = the real thing. */
    int tun_fd;               /* >= 0: use this fd instead of creating "utun" (set -1 for real) */
    fl_cmd_runner runner;     /* run = NULL -> execute ip/nmcli for real */
    const fl_gateway *gateway;/* NULL -> read /proc/net/route */
    const char *resolv_path;  /* NULL -> /etc/resolv.conf */
    int dns_port;             /* 0 -> 53 */
    const char *dns_listen;   /* NULL -> 127.0.0.1 */
    int no_dns;               /* do not run the DNS proxy / touch resolv.conf */
    int skip_priv_check;
    fl_vpn_transport_fn make_transport;   /* NULL -> real UDP/TCP sockets */
    void *transport_user;
    int handshake_timeout_ms; /* 0 -> 6000 (12000 in AUTO) */
    int report_interval_ms;   /* 0 -> 60000 */
    fl_wg_rand_fn wg_rand;    /* deterministic keys in tests (NULL = OpenSSL RAND) */
    void *wg_rand_user;
} fl_vpn_opts;

void fl_vpn_opts_init(fl_vpn_opts *o);   /* sensible defaults: protocol -1, tun_fd -1 */

typedef struct fl_vpn_status {
    fl_vpn_state state;
    int last_code;            /* last API code (3002 = OTP needed, 1010, ...) */
    char error[256];
    char node[128];
    char ip[64];
    char ipv6[80];
    int prefix;
    int mtu;
    int full;
    char proto[8];            /* "UDP" / "TCP" */
    char identifier[48];
    long long connected_unix;
    int mode;                 /* FL_MODE_TUN / FL_MODE_PROXY */
    int proxy_port;           /* proxy mode: bound port */
    char proxy_listen[64];
    fl_proxy_stats proxy;
    char upstream[160];       /* "direct" or "socks5 127.0.0.1:10808" */
    int forced_tcp;           /* UDP replaced by WG-over-TCP because of the upstream proxy */
    int reports_ok, reports_failed;
    fl_wg_stats wg;
} fl_vpn_status;

typedef struct fl_vpn {
    fl_client *client;                 /* borrowed */
    pthread_mutex_t mu;                /* guards st */
    pthread_mutex_t client_mu;         /* serialises use of client */
    fl_vpn_status st;
    fl_vpn_opts opts;
    fl_vpn_node node;                  /* deep copy of the gateway */
    char pub_b64[64];
    fl_wg_dev dev;
    int dev_up;
    fl_net_state net;
    int net_up;
    fl_dns_proxy dns;
    fl_resolv_backup resolv;
    /* retained /vpn/conn config for server-pushed setting updates, plus the
     * DNS proxy parameters needed to restart it; net_mu serialises route
     * changes from the DNS learned-route callback and the report thread */
    pthread_mutex_t net_mu;
    fl_vpn_peer_cfg peer_cfg;
    int peer_cfg_valid;
    fl_strlist dns_local;
    char dns_listen_str[64];
    int dns_port_num;
    int dns_all_to_vpn;
    /* proxy mode */
    fl_proxy *proxy;
    int pkt_fd;                        /* our end of the packet socketpair (WireGuard side) */
    char sign_token[256];              /* last /vpn/conn data.sign_token */
    /* report thread */
    pthread_t rep_thread;
    int rep_running;
    pthread_mutex_t rep_mu;
    pthread_cond_t rep_cv;
    int rep_stop;
} fl_vpn;

void fl_vpn_init(fl_vpn *v, fl_client *c);
void fl_vpn_free(fl_vpn *v);          /* disconnects first if needed */

/* blocking; returns 0 when connected. On failure the status holds the error
 * and everything set up so far has been undone. */
int  fl_vpn_connect(fl_vpn *v, const fl_vpn_node *node, const fl_vpn_opts *opts);
/* blocking; safe to call in any state */
void fl_vpn_disconnect(fl_vpn *v);
void fl_vpn_status_get(fl_vpn *v, fl_vpn_status *out);

void fl_vpn_lock_client(fl_vpn *v);
void fl_vpn_unlock_client(fl_vpn *v);

/* Pure: build the network plan from the node, the /vpn/conn answer and the mode. */
void fl_vpn_build_plan(const fl_vpn_node *node, const fl_vpn_peer_cfg *pc, int full, fl_net_plan *plan);

/* human-readable byte count ("1.2 MiB") */
void fl_fmt_bytes(unsigned long long n, char *out, size_t cap);

#endif
