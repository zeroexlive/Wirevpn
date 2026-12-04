/* fl_dns.h - VPN DNS (SPEC_VPN.md §4.4).
 *
 * Like the vendor daemon (and unlike the packaged dnsmasq assets, which its
 * daemon does not use), the client runs its own small DNS proxy on
 * 127.0.0.1:53 and points /etc/resolv.conf at it while connected:
 *   - names under a split domain (vpn_dns_domain_split), or every name in
 *     Full mode / when no split list was sent, go to vpn_dns (then
 *     vpn_dns_backup) through the tunnel,
 *   - everything else goes to the nameservers resolv.conf had before.
 * On disconnect resolv.conf is restored byte for byte (and re-linked if it
 * was a symlink, e.g. to systemd-resolved's stub file).
 *
 * PRIVILEGES: binding port 53 needs root or CAP_NET_BIND_SERVICE, and writing
 * /etc/resolv.conf needs root. fl_dns_check_privileges() reports what is
 * missing. The paths and the port are parameters so tests run unprivileged.
 *
 * The proxy serves both UDP and TCP on the same port (length-prefixed
 * messages, forwarded to the chosen upstream over TCP). When an answer for
 * a split domain carries A records, the optional on_learned callback is
 * invoked with those addresses (dynamic-domain route learning: the caller
 * routes them into the tunnel, e.g. with fl_net_add_route).
 *
 * Limitations: central_dns bloom filters are not done (format unknown). */
#ifndef FL_DNS_H
#define FL_DNS_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#include "fl_netcfg.h"

#define FL_RESOLV_CONF "/etc/resolv.conf"

/* ------------------------------------------------------------ resolv.conf */

typedef struct fl_resolv_backup {
    char path[256];
    char *content;            /* original bytes (NULL = file did not exist) */
    size_t len;
    char link_target[256];    /* "" unless it was a symlink */
    int installed;
} fl_resolv_backup;

/* nameservers listed in a resolv.conf text */
void fl_resolv_parse_nameservers(const char *text, fl_strlist *out);
/* Back up `path`, then write "nameserver <listen>..." + "search <domains> localdomain".
 * Returns 0 on success. */
int  fl_resolv_install(fl_resolv_backup *b, const char *path, const fl_strlist *listen,
                       const fl_strlist *search, char *err, size_t errcap);
/* Restore the backup (idempotent). 0 on success. */
int  fl_resolv_restore(fl_resolv_backup *b);

/* ------------------------------------------------------------ query helpers (pure) */

/* QNAME of a DNS query in dotted lower case, without the trailing dot.
 * Returns 0 on success. */
int fl_dns_qname(const uint8_t *msg, size_t n, char *out, size_t cap);
/* 1 when name equals one of the domains or is a sub-domain of one
 * (case-insensitive; leading "." or "*." on a domain is ignored) */
int fl_dns_domain_match(const char *name, const fl_strlist *domains);
/* A records of a DNS answer as dotted strings; returns how many were stored
 * (at most max), -1 when the message is malformed. */
int fl_dns_answer_a_records(const uint8_t *msg, size_t n, char ips[][64], int max);

/* ------------------------------------------------------------ proxy */

/* dynamic-domain route learning: A records learned for a split domain.
 * Called from the proxy thread; ips are dotted strings, valid only for
 * the duration of the call. */
typedef void (*fl_dns_learned_fn)(void *user, const char *qname,
                                  const char *const *ips, int nips);

typedef struct fl_dns_cfg {
    const char *listen_ip;     /* "127.0.0.1" */
    int port;                  /* 53 */
    fl_strlist vpn_dns;        /* vpn_dns then vpn_dns_backup */
    fl_strlist local_dns;      /* original nameservers */
    fl_strlist split_domains;
    int all_to_vpn;            /* Full mode, or no split list */
    int upstream_port;         /* 0 -> 53 (tests use a high port) */
    int upstream_port_vpn;     /* 0 -> upstream_port (tests: split upstreams
                                  on one loopback address, different ports) */
    int upstream_port_local;   /* 0 -> upstream_port */
    int no_tcp;                /* 1 = UDP only (default: also serve TCP) */
    fl_dns_learned_fn on_learned;
    void *on_learned_user;
} fl_dns_cfg;

typedef struct fl_dns_pending {
    int used;
    uint16_t client_id, proxy_id;
    uint8_t client_addr[32];   /* struct sockaddr_storage prefix (sockaddr_in/in6) */
    unsigned client_len;
    long long t_ms;
    char qname[256];
} fl_dns_pending;

#define FL_DNS_TCP_MAX_CLIENTS 8
#define FL_DNS_TCP_MSG_MAX 16384
#define FL_DNS_TCP_TIMEOUT_MS 5000

typedef struct fl_dns_tcp_client {
    int fd;                    /* client connection, -1 = free slot */
    int ufd;                   /* upstream connection, -1 = none */
    int state;                 /* internal */
    uint8_t *buf;              /* message being read / written (2-byte len + msg) */
    size_t have, want, sent;
    long long deadline_ms;
    char qname[256];
} fl_dns_tcp_client;

typedef struct fl_dns_proxy {
    pthread_t thread;
    int running;
    volatile int stop;
    int lfd, ufd;              /* UDP listen socket, UDP upstream socket */
    int tfd;                   /* TCP listen socket, -1 = TCP unavailable/off */
    char tcp_error[128];       /* why TCP is unavailable, when tfd < 0 */
    fl_dns_cfg cfg;
    fl_dns_pending pend[256];
    fl_dns_tcp_client tcp[FL_DNS_TCP_MAX_CLIENTS];
    uint16_t next_id;
    uint64_t queries, to_vpn, to_local;
    uint64_t tcp_queries, learned;   /* learned = on_learned invocations */
} fl_dns_proxy;

/* Choose an upstream for a name: returns the server string (borrowed) or NULL */
const char *fl_dns_pick_upstream(const fl_dns_cfg *cfg, const char *qname);

int  fl_dns_proxy_start(fl_dns_proxy *p, const fl_dns_cfg *cfg, char *err, size_t errcap);
void fl_dns_proxy_stop(fl_dns_proxy *p);
void fl_dns_cfg_free(fl_dns_cfg *c);

int  fl_dns_check_privileges(const char *resolv_path, int port, char *why, size_t cap);

#endif
