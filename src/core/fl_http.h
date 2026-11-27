/* fl_http.h - transport abstraction + cookie jar.
 *
 * The client never calls libcurl directly: it goes through an fl_transport,
 * so tests plug in a scripted mock (tests/mock_http.c) and the app plugs in
 * the libcurl implementation (fl_http_curl.c). */
#ifndef FL_HTTP_H
#define FL_HTTP_H

#include <stddef.h>
#include <time.h>

typedef struct fl_header {
    const char *name;
    const char *value;
} fl_header;

typedef enum fl_tls_mode {
    FL_TLS_SYSTEM = 0,      /* system trust store, full host verification */
    FL_TLS_CUSTOM_CA,       /* trust ca_pem (tenant self-signed CA), full host verification */
    FL_TLS_NODE             /* VPN node by IP: ca_pem if set else system, peer verified, host name not */
} fl_tls_mode;

typedef struct fl_http_request {
    const char *method;     /* "GET" / "POST" */
    const char *url;        /* absolute https URL incl. query */
    const fl_header *headers;
    int header_count;
    const char *body;       /* NULL for no body */
    size_t body_len;
    fl_tls_mode tls;
    const char *ca_pem;     /* for FL_TLS_CUSTOM_CA / FL_TLS_NODE */
    const char *pinned_key; /* curl CURLOPT_PINNEDPUBLICKEY syntax ("sha256//..."), NULL = no pin */
    int insecure;           /* disable peer verification (explicit opt-in only) */
    long timeout_ms;
    /* upstream proxy (chaining, F3): curl proxy URL ("socks5h://h:p" /
     * "http://h:p"), NULL = direct. Credentials separately. */
    const char *proxy;
    const char *proxy_user, *proxy_pass;
} fl_http_request;

typedef struct fl_http_response {
    long status;            /* HTTP status, 0 on transport failure */
    char *body;             /* NUL-terminated */
    size_t body_len;
    char **set_cookies;     /* raw Set-Cookie header values */
    int set_cookie_count;
    char *date;             /* raw Date header, may be NULL */
    char error[256];        /* transport error text when status == 0 */
} fl_http_response;

void fl_http_response_free(fl_http_response *r);
/* helper for transports: record one response header line "Name: value" */
void fl_http_response_add_header_line(fl_http_response *r, const char *line, size_t len);

typedef struct fl_transport {
    /* returns 0 when an HTTP response was received (any status), -1 on transport failure */
    int (*perform)(void *user, const fl_http_request *req, fl_http_response *resp);
    void *user;
} fl_transport;

/* libcurl transport (fl_http_curl.c) */
int  fl_http_curl_global_init(void);
void fl_http_curl_global_cleanup(void);
fl_transport fl_http_curl_transport(void);

/* ------------------------------------------------------------ cookies */

typedef struct fl_cookie {
    char *name, *value, *domain, *path;
    int host_only;          /* no Domain attribute: exact host match */
    time_t expires;         /* 0 = session cookie */
} fl_cookie;

typedef struct fl_cookie_jar {
    fl_cookie *items;
    int count, cap;
} fl_cookie_jar;

void fl_jar_free(fl_cookie_jar *j);
/* apply one Set-Cookie value received from `host` for request `path` */
void fl_jar_set_from_header(fl_cookie_jar *j, const char *host, const char *req_path, const char *set_cookie, time_t now);
/* insert or replace a cookie directly */
void fl_jar_put(fl_cookie_jar *j, const char *name, const char *value, const char *domain, const char *path,
                int host_only, time_t expires);
/* value of cookie `name` that applies to host (NULL if none) */
const char *fl_jar_get(const fl_cookie_jar *j, const char *host, const char *name);
/* Cookie header for host+path, "a=1; b=2" (insertion order). If also_host is
 * non-NULL, cookies for that host are sent too (VPN nodes share the tenant
 * jar, SPEC_VPN §2.1). malloc'd, "" when none. */
char *fl_jar_header(const fl_cookie_jar *j, const char *host, const char *path, const char *also_host, time_t now);
void fl_jar_remove_expired(fl_cookie_jar *j, time_t now);
void fl_jar_clear(fl_cookie_jar *j);

/* RFC 7231 / RFC 6265 date ("Wed, 21 Oct 2015 07:28:00 GMT") -> UTC epoch, 0 on error */
time_t fl_parse_http_date(const char *s);

/* ------------------------------------------------------------ URL helpers */

/* split "https://host:port/path?query" into malloc'd parts (any may be "") */
int fl_url_split(const char *url, char **host, char **path, char **query);

#endif
