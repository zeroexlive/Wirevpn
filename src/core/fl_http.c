#include "fl_http.h"
#include "fl_util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void fl_http_response_free(fl_http_response *r) {
    if (!r) return;
    free(r->body);
    for (int i = 0; i < r->set_cookie_count; i++) free(r->set_cookies[i]);
    free(r->set_cookies);
    free(r->date);
    memset(r, 0, sizeof *r);
}

static int header_is(const char *line, size_t len, const char *name, const char **value, size_t *vlen) {
    size_t n = strlen(name);
    if (len <= n || line[n] != ':') return 0;
    for (size_t i = 0; i < n; i++)
        if (tolower((unsigned char)line[i]) != tolower((unsigned char)name[i])) return 0;
    const char *v = line + n + 1;
    const char *e = line + len;
    while (v < e && (*v == ' ' || *v == '\t')) v++;
    while (e > v && (e[-1] == '\r' || e[-1] == '\n' || e[-1] == ' ')) e--;
    *value = v;
    *vlen = (size_t)(e - v);
    return 1;
}

void fl_http_response_add_header_line(fl_http_response *r, const char *line, size_t len) {
    const char *v;
    size_t vl;
    if (header_is(line, len, "set-cookie", &v, &vl)) {
        char **n = realloc(r->set_cookies, sizeof(char *) * (size_t)(r->set_cookie_count + 1));
        if (!n) return;
        r->set_cookies = n;
        r->set_cookies[r->set_cookie_count] = fl_strndup(v, vl);
        if (r->set_cookies[r->set_cookie_count]) r->set_cookie_count++;
    } else if (header_is(line, len, "date", &v, &vl)) {
        free(r->date);
        r->date = fl_strndup(v, vl);
    }
}

/* ------------------------------------------------------------ cookie jar */

static void cookie_free(fl_cookie *c) {
    free(c->name);
    free(c->value);
    free(c->domain);
    free(c->path);
}

void fl_jar_free(fl_cookie_jar *j) {
    for (int i = 0; i < j->count; i++) cookie_free(&j->items[i]);
    free(j->items);
    memset(j, 0, sizeof *j);
}

void fl_jar_clear(fl_cookie_jar *j) { fl_jar_free(j); }

static void lower(char *s) {
    for (; s && *s; s++) *s = (char)tolower((unsigned char)*s);
}

void fl_jar_put(fl_cookie_jar *j, const char *name, const char *value, const char *domain, const char *path,
                int host_only, time_t expires) {
    if (!name || !*name || !domain) return;
    char *dom = fl_strdup(domain[0] == '.' ? domain + 1 : domain);
    lower(dom);
    const char *pth = (path && *path) ? path : "/";
    for (int i = 0; i < j->count; i++) {
        fl_cookie *c = &j->items[i];
        if (strcmp(c->name, name) == 0 && strcmp(c->domain, dom) == 0 && strcmp(c->path, pth) == 0) {
            fl_set_str(&c->value, value ? value : "");
            c->host_only = host_only;
            c->expires = expires;
            free(dom);
            return;
        }
    }
    if (j->count == j->cap) {
        int cap = j->cap ? j->cap * 2 : 8;
        fl_cookie *n = realloc(j->items, sizeof *n * (size_t)cap);
        if (!n) { free(dom); return; }
        j->items = n;
        j->cap = cap;
    }
    fl_cookie *c = &j->items[j->count++];
    c->name = fl_strdup(name);
    c->value = fl_strdup(value ? value : "");
    c->domain = dom;
    c->path = fl_strdup(pth);
    c->host_only = host_only;
    c->expires = expires;
}

static void jar_delete(fl_cookie_jar *j, int i) {
    cookie_free(&j->items[i]);
    memmove(&j->items[i], &j->items[i + 1], sizeof(fl_cookie) * (size_t)(j->count - i - 1));
    j->count--;
}

void fl_jar_remove_expired(fl_cookie_jar *j, time_t now) {
    for (int i = j->count - 1; i >= 0; i--)
        if (j->items[i].expires && j->items[i].expires <= now) jar_delete(j, i);
}

static time_t parse_http_date(const char *s);

void fl_jar_set_from_header(fl_cookie_jar *j, const char *host, const char *req_path, const char *set_cookie, time_t now) {
    char *copy = fl_strdup(set_cookie);
    if (!copy) return;
    char *save = NULL;
    char *nv = strtok_r(copy, ";", &save);
    if (!nv) { free(copy); return; }
    char *eq = strchr(nv, '=');
    if (!eq) { free(copy); return; }
    *eq = 0;
    char *name = nv, *value = eq + 1;
    fl_trim_inplace(name);
    fl_trim_inplace(value);
    if (value[0] == '"' && strlen(value) >= 2 && value[strlen(value) - 1] == '"') {
        value[strlen(value) - 1] = 0;
        value++;
    }
    char *domain = NULL, *path = NULL;
    time_t expires = 0;
    int have_max_age = 0, delete_now = 0;
    for (char *a = strtok_r(NULL, ";", &save); a; a = strtok_r(NULL, ";", &save)) {
        char *av = strchr(a, '=');
        if (av) *av++ = 0;
        fl_trim_inplace(a);
        if (av) fl_trim_inplace(av);
        if (!fl_strcasecmp(a, "domain") && av && *av) domain = av;
        else if (!fl_strcasecmp(a, "path") && av && *av == '/') path = av;
        else if (!fl_strcasecmp(a, "max-age") && av) {
            long ma = strtol(av, NULL, 10);
            have_max_age = 1;
            if (ma <= 0) delete_now = 1; else expires = now + ma;
        } else if (!fl_strcasecmp(a, "expires") && av && !have_max_age) {
            time_t t = parse_http_date(av);
            if (t > 0) { expires = t; if (t <= now) delete_now = 1; }
        }
    }
    char *dpath = NULL;
    if (!path) {
        /* Tenant auth cookies must reach every API path (/api/info/ping for
         * session resume, /api/vpn/list, node calls). Some tenants set them
         * from /api/v1/login without a Path attribute; the RFC 6265
         * default-path would scope them to /api/v1 and the saved session
         * could never be resumed. Same host only: host_only is unchanged. */
        if (!strcmp(name, "vpn-token") || !strcmp(name, "jwt-token") ||
            !strcmp(name, "csrf-token") || !strcmp(name, "admin-csrf-token")) {
            path = "/";
        } else {   /* RFC 6265 default-path */
            const char *rp = (req_path && req_path[0] == '/') ? req_path : "/";
            const char *last = strrchr(rp, '/');
            dpath = (last && last != rp) ? fl_strndup(rp, (size_t)(last - rp)) : fl_strdup("/");
            path = dpath;
        }
    }
    const char *dom = domain ? domain : host;
    if (delete_now) {
        char *d = fl_strdup(dom[0] == '.' ? dom + 1 : dom);
        lower(d);
        for (int i = j->count - 1; i >= 0; i--)
            if (!strcmp(j->items[i].name, name) && !strcmp(j->items[i].domain, d)) jar_delete(j, i);
        free(d);
    } else {
        fl_jar_put(j, name, value, dom, path, domain == NULL, expires);
    }
    free(dpath);
    free(copy);
}

static int domain_match(const fl_cookie *c, const char *host) {
    if (!host) return 0;
    if (!fl_strcasecmp(c->domain, host)) return 1;
    if (c->host_only) return 0;
    size_t hl = strlen(host), dl = strlen(c->domain);
    return hl > dl && host[hl - dl - 1] == '.' && !fl_strcasecmp(host + hl - dl, c->domain);
}

static int path_match(const fl_cookie *c, const char *path) {
    size_t n = strlen(c->path);
    if (!path || !*path) path = "/";
    if (strncmp(path, c->path, n)) return 0;
    return path[n] == 0 || c->path[n - 1] == '/' || path[n] == '/';
}

const char *fl_jar_get(const fl_cookie_jar *j, const char *host, const char *name) {
    for (int i = 0; i < j->count; i++)
        if (!strcmp(j->items[i].name, name) && domain_match(&j->items[i], host)) return j->items[i].value;
    return NULL;
}

char *fl_jar_header(const fl_cookie_jar *j, const char *host, const char *path, const char *also_host, time_t now) {
    fl_buf b = {0};
    for (int i = 0; i < j->count; i++) {
        const fl_cookie *c = &j->items[i];
        if (c->expires && c->expires <= now) continue;
        int ok = domain_match(c, host) && path_match(c, path);
        if (!ok && also_host) ok = domain_match(c, also_host);
        if (!ok) continue;
        if (b.len) fl_buf_puts(&b, "; ");
        fl_buf_printf(&b, "%s=%s", c->name, c->value);
    }
    return fl_buf_steal(&b);
}

/* "Wed, 21 Oct 2015 07:28:00 GMT" (and the common dashed variant) -> UTC epoch */
static time_t parse_http_date(const char *s) {
    static const char *mon[] = {"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"};
    int day = 0, year = 0, hh = 0, mm = 0, ss = 0, m = -1;
    char mbuf[4] = {0};
    const char *p = strchr(s, ',');
    p = p ? p + 1 : s;
    while (*p == ' ') p++;
    if (sscanf(p, "%d%*[ -]%3c%*[ -]%d %d:%d:%d", &day, mbuf, &year, &hh, &mm, &ss) != 6) return 0;
    for (int i = 0; i < 12; i++)
        if (!fl_strcasecmp(mbuf, mon[i])) m = i;
    if (m < 0) return 0;
    if (year < 100) year += year < 70 ? 2000 : 1900;
    /* days from civil (Howard Hinnant), avoids timegm portability issues */
    int y = year - (m < 2);
    int era = (y >= 0 ? y : y - 399) / 400;
    int yoe = y - era * 400;
    int mp = (m + 10) % 12;
    int doy = (153 * mp + 2) / 5 + day - 1;
    int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    long long days = (long long)era * 146097 + doe - 719468;
    return (time_t)(days * 86400 + hh * 3600 + mm * 60 + ss);
}

time_t fl_parse_http_date(const char *s) { return s ? parse_http_date(s) : 0; }

int fl_url_split(const char *url, char **host, char **path, char **query) {
    *host = *path = *query = NULL;
    const char *p = strstr(url, "://");
    p = p ? p + 3 : url;
    const char *hend = p + strcspn(p, "/?#");
    const char *h = p;
    /* strip userinfo, keep [v6] brackets, drop port */
    const char *at = memchr(h, '@', (size_t)(hend - h));
    if (at) h = at + 1;
    const char *port = NULL;
    if (*h == '[') {
        const char *rb = memchr(h, ']', (size_t)(hend - h));
        if (rb) { port = rb + 1 < hend && rb[1] == ':' ? rb + 1 : NULL; *host = fl_strndup(h + 1, (size_t)(rb - h - 1)); }
    } else {
        port = memchr(h, ':', (size_t)(hend - h));
        *host = fl_strndup(h, (size_t)((port ? port : hend) - h));
    }
    if (!*host) *host = fl_strdup("");
    const char *q = hend;
    const char *pend = q + strcspn(q, "?#");
    *path = (pend > q) ? fl_strndup(q, (size_t)(pend - q)) : fl_strdup("/");
    if (*pend == '?') {
        const char *qs = pend + 1;
        *query = fl_strndup(qs, strcspn(qs, "#"));
    } else {
        *query = fl_strdup("");
    }
    if (*host) lower(*host);
    return (*host && *path && *query) ? 0 : -1;
}
