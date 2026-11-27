#include "mock_http.h"
#include "fl_util.h"

#include <stdlib.h>
#include <string.h>

void mock_init(mock_http *m) { memset(m, 0, sizeof *m); }

void mock_free(mock_http *m) {
    for (int i = 0; i < m->nroutes; i++) {
        free(m->routes[i].path); free(m->routes[i].body); free(m->routes[i].set_cookie); free(m->routes[i].date);
    }
    for (int i = 0; i < m->nreqs; i++) {
        free(m->reqs[i].method); free(m->reqs[i].url); free(m->reqs[i].body);
        free(m->reqs[i].proxy); free(m->reqs[i].proxy_user);
        for (int j = 0; j < m->reqs[i].nh; j++) { free(m->reqs[i].hname[j]); free(m->reqs[i].hval[j]); }
    }
    memset(m, 0, sizeof *m);
}

void mock_add_date(mock_http *m, const char *path, long status, const char *body, const char *date) {
    if (m->nroutes >= MOCK_MAX) return;
    mock_route *r = &m->routes[m->nroutes++];
    r->path = fl_strdup(path);
    r->status = status;
    r->body = fl_strdup(body ? body : "");
    r->date = fl_strdup(date);
}

void mock_add(mock_http *m, const char *path, long status, const char *body, const char *set_cookie) {
    mock_add_date(m, path, status, body, NULL);
    if (m->nroutes) m->routes[m->nroutes - 1].set_cookie = fl_strdup(set_cookie);
}

static int route_matches(const mock_route *r, const char *url, const char *path) {
    if (strstr(r->path, "://")) return strncmp(url, r->path, strlen(r->path)) == 0;
    return strcmp(r->path, path) == 0;
}

static int perform(void *user, const fl_http_request *req, fl_http_response *resp) {
    mock_http *m = user;
    memset(resp, 0, sizeof *resp);
    if (m->nreqs < MOCK_MAX) {
        mock_req *q = &m->reqs[m->nreqs++];
        q->method = fl_strdup(req->method);
        q->url = fl_strdup(req->url);
        q->body = req->body ? fl_strndup(req->body, req->body_len) : NULL;
        q->proxy = req->proxy ? fl_strdup(req->proxy) : NULL;
        q->proxy_user = req->proxy_user ? fl_strdup(req->proxy_user) : NULL;
        for (int i = 0; i < req->header_count && i < 16; i++) {
            q->hname[q->nh] = fl_strdup(req->headers[i].name);
            q->hval[q->nh] = fl_strdup(req->headers[i].value);
            q->nh++;
        }
    }
    char *host, *path, *query;
    fl_url_split(req->url, &host, &path, &query);
    mock_route *hit = NULL;
    for (int i = 0; i < m->nroutes && !hit; i++)
        if (!m->routes[i].used && route_matches(&m->routes[i], req->url, path)) hit = &m->routes[i];
    free(host); free(path); free(query);
    if (!hit) {
        resp->status = 404;
        resp->body = fl_strdup("{\"code\":404,\"message\":\"mock: no route\"}");
        resp->body_len = strlen(resp->body);
        return 0;
    }
    hit->used = 1;
    if (hit->status == 0) {
        fl_strlcpy(resp->error, "mock: connection refused", sizeof resp->error);
        return -1;
    }
    resp->status = hit->status;
    resp->body = fl_strdup(hit->body);
    resp->body_len = strlen(resp->body);
    if (hit->set_cookie) {
        resp->set_cookies = malloc(sizeof(char *));
        resp->set_cookies[0] = fl_strdup(hit->set_cookie);
        resp->set_cookie_count = 1;
    }
    if (hit->date) resp->date = fl_strdup(hit->date);
    return 0;
}

fl_transport mock_transport(mock_http *m) {
    fl_transport t = { perform, m };
    return t;
}

const char *mock_header(const mock_req *r, const char *name) {
    for (int i = 0; i < r->nh; i++)
        if (!fl_strcasecmp(r->hname[i], name)) return r->hval[i];
    return NULL;
}

const mock_req *mock_last(const mock_http *m) { return m->nreqs ? &m->reqs[m->nreqs - 1] : NULL; }

int mock_pending(const mock_http *m) {
    int n = 0;
    for (int i = 0; i < m->nroutes; i++) n += !m->routes[i].used;
    return n;
}
