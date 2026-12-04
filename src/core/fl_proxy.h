/* fl_proxy.h - proxy mode (F3): a local SOCKS5 + HTTP proxy that carries
 * connections through the FeiLian WireGuard tunnel with a user-space TCP/IP
 * stack (fl_netstack.h). No root, no TUN, no routes, no resolv.conf.
 *
 * One listening port serves both protocols (the first byte decides):
 *   SOCKS5  RFC 1928, method "no authentication", CONNECT and UDP
 *           ASSOCIATE (BIND answers "command not supported"); ATYP IPv4,
 *           domain, IPv6. UDP relay datagrams follow the same tunnel/direct
 *           routing as CONNECT and are only accepted from the associated
 *           client; replies only from destinations the client sent to.
 *           SOCKS UDP fragmentation (FRAG != 0) is dropped. IPv6 goes
 *           through the tunnel when tun_ip6 is set, else direct/fail per
 *           the routing rules below.
 *   HTTP    CONNECT host:port, and plain "GET http://host/..." forwarding
 *           (absolute-form rewritten to origin-form, Proxy-* headers dropped,
 *           Connection: close, so one origin per client connection).
 *
 * Routing of each connection:
 *   Full mode                    -> tunnel
 *   Split mode, destination in the gateway's route list or a VPN DNS server
 *                                -> tunnel
 *   otherwise                    -> direct from this host (proxy_direct=1,
 *                                   default) or tunnel (proxy_direct=0)
 * Name resolution for domain targets: VPN DNS through the tunnel (UDP) when
 * the name is under a split domain, in Full mode, or when the gateway sent no
 * split list; else (and as a fallback) the system resolver on a helper thread.
 *
 * The listener binds 127.0.0.1 by default; it has no authentication, so do
 * not bind a public address. */
#ifndef FL_PROXY_H
#define FL_PROXY_H

#include <stdint.h>

#include "fl_netcfg.h"
#include "fl_netstack.h"

typedef struct fl_proxy_cfg {
    const char *listen_ip;     /* NULL -> 127.0.0.1 */
    int port;                  /* 0 -> ephemeral (tests) */
    uint32_t tun_ip;           /* tunnel address, host order */
    uint8_t tun_ip6[16];       /* IPv6 tunnel address, network order */
    int has_tun_ip6;           /* tun_ip6 is valid: IPv6 may use the tunnel */
    int mtu;
    int full;
    fl_strlist routes4;        /* tunnel routes "a.b.c.d/len" */
    fl_strlist routes6;        /* tunnel routes "fd00::/8" */
    fl_strlist vpn_dns;        /* IPv4 literals */
    fl_strlist vpn_dns6;       /* IPv6 literals */
    fl_strlist split_domains;
    int direct;                /* non-tunnel destinations go direct */
    int dns_port;              /* 0 -> 53 */
} fl_proxy_cfg;

typedef struct fl_proxy_stats {
    uint64_t conns_total, conns_tunnel, conns_direct, conns_failed;
    int active;
    fl_ns_stats ns;
} fl_proxy_stats;

typedef struct fl_proxy fl_proxy;

/* Start the proxy thread. pkt_fd is one end of a SOCK_SEQPACKET/SOCK_DGRAM
 * pair whose other end the WireGuard device uses as its "TUN" (ownership of
 * pkt_fd passes to the proxy). NULL on error (err filled). */
fl_proxy *fl_proxy_start(const fl_proxy_cfg *cfg, int pkt_fd, char *err, size_t errcap);
void      fl_proxy_stop(fl_proxy *p);
int       fl_proxy_port(const fl_proxy *p);
void      fl_proxy_stats_get(fl_proxy *p, fl_proxy_stats *out);
void      fl_proxy_cfg_free(fl_proxy_cfg *c);

/* pure routing decision (tests) */
int fl_proxy_route_tunnel(const fl_proxy_cfg *cfg, uint32_t ip);
int fl_proxy_route_tunnel6(const fl_proxy_cfg *cfg, const uint8_t addr[16]);

/* DNS helpers (pure): build an A query; parse the first A answer.
 * Return query length / 0 ok, -1 on error / no A record. */
int fl_dns_build_a_query(uint16_t id, const char *name, uint8_t *out, size_t cap);
int fl_dns_parse_a_answer(const uint8_t *msg, size_t n, uint16_t id, uint32_t *ip_out);

#endif
