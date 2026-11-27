/* fl_upstream.h - outbound connections through an UPSTREAM proxy (F3,
 * "VPN chaining"): e.g. v2ray -> FeiLian -> target.
 *
 * Config `upstream_proxy` = "socks5://[user:pass@]host:port" (also socks5h://,
 * socks://) or "http://[user:pass@]host:port" (HTTP CONNECT). When set:
 *   - tenant / discovery / gateway-node HTTPS goes through it (libcurl
 *     CURLOPT_PROXY; host names are resolved by the proxy: socks5h),
 *   - the WireGuard-over-TCP transport dials the gateway's vpn_port through
 *     it (SOCKS5 CONNECT / HTTP CONNECT, fl_upstream_dial),
 *   - UDP cannot be carried (SOCKS5 UDP ASSOCIATE is rarely offered by local
 *     v2ray/xray inbounds and HTTP proxies have no UDP at all), so the tunnel
 *     is forced onto the TCP transport (fl_vpn.c).
 *
 * SOCKS5: RFC 1928 CONNECT with ATYP domain/IPv4/IPv6, auth methods "none"
 * and RFC 1929 username/password. HTTP: CONNECT host:port HTTP/1.1 with
 * optional Basic Proxy-Authorization. TLS to the proxy itself (https://) is
 * not supported. */
#ifndef FL_UPSTREAM_H
#define FL_UPSTREAM_H

#include <stddef.h>

typedef enum fl_up_scheme { FL_UP_NONE = 0, FL_UP_SOCKS5, FL_UP_HTTP } fl_up_scheme;

typedef struct fl_upstream {
    int scheme;            /* fl_up_scheme */
    char host[256];
    int port;
    char user[256];
    char pass[256];
} fl_upstream;

/* NULL / "" -> FL_UP_NONE and 0. 0 ok, -1 malformed (err filled). */
int  fl_upstream_parse(const char *url, fl_upstream *u, char *err, size_t errcap);
void fl_upstream_wipe(fl_upstream *u);
/* curl proxy URL without credentials: "socks5h://host:port" / "http://host:port" */
int  fl_upstream_curl_url(const fl_upstream *u, char *out, size_t cap);
/* "socks5 127.0.0.1:10808" (no credentials) for logs/UI */
void fl_upstream_describe(const fl_upstream *u, char *out, size_t cap);

/* TCP connection to host:port through the proxy (direct when scheme NONE).
 * Returns a connected, BLOCKING socket fd, or -1 (err filled). */
int fl_upstream_dial(const fl_upstream *u, const char *host, int port, int timeout_ms, char *err, size_t errcap);

/* protocol steps on an fd already connected to the proxy (tests use them) */
int fl_socks5_connect(int fd, const char *user, const char *pass, const char *host, int port, int timeout_ms,
                      char *err, size_t errcap);
int fl_http_connect(int fd, const char *user, const char *pass, const char *host, int port, int timeout_ms,
                    char *err, size_t errcap);

/* plain TCP connect with a timeout (any address family); blocking fd or -1 */
int fl_tcp_connect_timeout(const char *host, int port, int timeout_ms, char *err, size_t errcap);

#endif
