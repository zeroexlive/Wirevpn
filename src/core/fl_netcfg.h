/* fl_netcfg.h - TUN device, addresses and routes (SPEC_VPN.md §4.2-4.3).
 *
 * Same approach as the vendor daemon: the TUN device "utun" is created with
 * open("/dev/net/tun") + TUNSETIFF (IFF_TUN|IFF_NO_PI), and everything else
 * is done by shelling out to `ip` (and `nmcli device delete utun` first, when
 * nmcli exists). Every command goes through an fl_cmd_runner, so the tests
 * record the exact command lines without executing anything.
 *
 * PRIVILEGES: creating the TUN and changing addresses/routes needs root or
 * CAP_NET_ADMIN. fl_net_check_privileges() says what is missing.
 *
 * Nothing here is sent anywhere: the default gateway and interface are read
 * from /proc/net/route only to keep the gateway's own address off the tunnel. */
#ifndef FL_NETCFG_H
#define FL_NETCFG_H

#include <stddef.h>

#define FL_TUN_NAME "utun"

/* argv is NULL-terminated. Return the exit status (0 = success). */
typedef int (*fl_cmd_fn)(void *user, const char *const *argv);

typedef struct fl_cmd_runner {
    fl_cmd_fn run;     /* NULL -> fork/execvp, output discarded */
    void *user;
} fl_cmd_runner;

int fl_cmd_exec_default(void *user, const char *const *argv);
/* run a command line split on spaces (no quoting; all our arguments are simple tokens) */
int fl_cmd_line(const fl_cmd_runner *r, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;

typedef struct fl_strlist {
    char **v;
    int n;
} fl_strlist;

void fl_strlist_add(fl_strlist *l, const char *s);
void fl_strlist_free(fl_strlist *l);
int  fl_strlist_has(const fl_strlist *l, const char *s);

/* What the tunnel needs, built from /vpn/conn + the node item. */
typedef struct fl_net_plan {
    char ip[64];               /* assigned IPv4 */
    int prefix;                /* from ip_mask ("24" or "255.255.255.0"); 32 when absent */
    char ipv6[80];             /* optional "addr/len" or addr */
    int mtu;
    int full;                  /* 1 = Full mode, 0 = Split */
    char endpoint[64];         /* gateway VPN IP (kept off the tunnel) */
    fl_strlist routes4, routes6;     /* tunnel routes, normalised "net/len" */
    fl_strlist exclude4;             /* via the original gateway */
    fl_strlist dns_hosts4;           /* vpn DNS servers: always routed into the tunnel */
} fl_net_plan;

/* original default route */
typedef struct fl_gateway {
    char gw[64];               /* "" when the default route has no gateway (p2p) */
    char dev[32];
} fl_gateway;

/* Parse /proc/net/route text; 0 when a default IPv4 route was found. */
int fl_parse_proc_route(const char *text, fl_gateway *out);
int fl_read_default_gateway(fl_gateway *out);

/* "10.0.0.0/8" stays, "10.1.2.3" -> "10.1.2.3/32", "fd00::/8" stays, bare v6 -> /128.
 * Returns 4, 6, or 0 when not an address. out gets the normalised text. */
int fl_route_normalise(const char *in, char *out, size_t cap);
/* "24" / "255.255.255.0" -> 24; -1 when invalid */
int fl_mask_to_prefix(const char *mask);

void fl_net_plan_free(fl_net_plan *p);

/* Privilege check: 0 when we may create the TUN and change routes (root or
 * CAP_NET_ADMIN in the effective set). Fills why[] otherwise. */
int fl_net_check_privileges(char *why, size_t cap);

typedef struct fl_net_state {
    int tun_fd;
    int own_fd;                /* we opened the TUN (not a test override) */
    int up;
    fl_net_plan plan;          /* copy used for teardown */
    fl_gateway gw;
    fl_strlist added_routes;   /* exact "ip route del ..." args to undo, in order added */
} fl_net_state;

/* Create the TUN (unless tun_fd_override >= 0, used by tests) and apply
 * address, MTU and routes. On failure everything already done is undone.
 * Returns 0 and fills st. */
int  fl_net_up(fl_net_state *st, const fl_net_plan *plan, const fl_gateway *gw, const fl_cmd_runner *r,
               int tun_fd_override, char *err, size_t errcap);
/* Remove routes and addresses added by fl_net_up and close the TUN. Idempotent. */
void fl_net_down(fl_net_state *st, const fl_cmd_runner *r);

/* open /dev/net/tun and attach `name` (IFF_TUN|IFF_NO_PI); returns fd or -1 */
int fl_tun_open(const char *name, char *err, size_t errcap);

/* ------------------------------------------------------------ dynamic routes
 * Routes learned while connected (dynamic-domain DNS answers, server-pushed
 * route updates): added through the tunnel and recorded so fl_net_down
 * removes them. Both return 1 when a change was made, 0 when there was
 * nothing to do (already routed / not one of ours), -1 on error. */
int fl_net_add_route(fl_net_state *st, const fl_cmd_runner *r, const char *route,
                     char *err, size_t errcap);
int fl_net_remove_route(fl_net_state *st, const fl_cmd_runner *r, const char *route,
                        char *err, size_t errcap);

/* ------------------------------------------------------------ MTU probing
 * Bounded binary-search helper: the caller probes fl_mtu_probe_next() with
 * whatever mechanism it has (sized packet + reply, PMTU signal, ...) and
 * reports the outcome. The vendor's exact probing packets are not in the
 * spec, so this deliberately does not invent a wire format. */
typedef struct fl_mtu_probe {
    int lo;          /* smallest candidate (inclusive) */
    int hi;          /* largest candidate (inclusive) */
    int best;        /* largest size known to work, 0 = none yet */
    int current;     /* size of the probe in flight, 0 = none */
    int probes;      /* probes reported so far */
    int max_probes;  /* hard bound */
    int done;
} fl_mtu_probe;

/* Candidates are clamped to 576..9000; max_probes <= 0 means 16. */
void fl_mtu_probe_init(fl_mtu_probe *p, int min_mtu, int max_mtu, int max_probes);
/* Next size to probe, or 0 when done (best holds the answer). */
int  fl_mtu_probe_next(fl_mtu_probe *p);
/* Record the outcome for `size` (usually the value from fl_mtu_probe_next). */
void fl_mtu_probe_report(fl_mtu_probe *p, int size, int success);
/* Inner tunnel MTU for a path MTU: subtracts WireGuard overhead
 * (outer IP+UDP 28 + WG header/tag 32 = 60 for IPv4, 80 for IPv6;
 * +4 more for WG-over-TCP framing), clamped to 576..9000. */
int  fl_mtu_tunnel_for_path(int path_mtu, int ipv6_outer, int tcp_transport);
/* TCP MSS (advmss) for a tunnel MTU: mtu - 40 (IPv4) or mtu - 60 (IPv6). */
int  fl_mtu_tcp_mss(int mtu, int ipv6_inner);

#endif
