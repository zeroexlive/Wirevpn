/* Scripted fl_transport for tests: queued responses matched by URL path,
 * every request recorded for inspection. */
#ifndef MOCK_HTTP_H
#define MOCK_HTTP_H
#include "fl_http.h"

#define MOCK_MAX 64

typedef struct mock_route {
    char *path;          /* URL path, or full "https://host/path" prefix */
    long status;         /* 0 = transport failure */
    char *body;
    char *set_cookie;    /* optional single Set-Cookie value */
    char *date;          /* optional Date header */
    int used;
} mock_route;

typedef struct mock_req {
    char *method, *url, *body;
    char *hname[16], *hval[16];
    int nh;
    char *proxy, *proxy_user;   /* upstream proxy the request was told to use */
} mock_req;

typedef struct mock_http {
    mock_route routes[MOCK_MAX];
    int nroutes;
    mock_req reqs[MOCK_MAX];
    int nreqs;
} mock_http;

void mock_init(mock_http *m);
void mock_free(mock_http *m);
void mock_add(mock_http *m, const char *path, long status, const char *body, const char *set_cookie);
void mock_add_date(mock_http *m, const char *path, long status, const char *body, const char *date);
fl_transport mock_transport(mock_http *m);
const char *mock_header(const mock_req *r, const char *name);   /* case-insensitive */
const mock_req *mock_last(const mock_http *m);
int mock_pending(const mock_http *m);   /* routes not consumed */
#endif
