/* libcurl implementation of fl_transport. Cookies are NOT handled by curl's
 * cookie engine: the core manages its own jar so the exact Cookie header that
 * goes on the wire is also what gets signed (SPEC_VPN §2.4 bit 5). */
#include "fl_http.h"
#include "fl_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <curl/curl.h>

int fl_http_curl_global_init(void) { return curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK ? 0 : -1; }
void fl_http_curl_global_cleanup(void) { curl_global_cleanup(); }

typedef struct sink {
    fl_buf body;
    fl_http_response *resp;
    size_t limit;
} sink;

static size_t on_body(char *p, size_t sz, size_t n, void *u) {
    sink *s = u;
    size_t len = sz * n;
    if (s->body.len + len > s->limit) return 0;   /* abort oversized bodies */
    return fl_buf_append(&s->body, p, len) ? 0 : len;
}

static size_t on_header(char *p, size_t sz, size_t n, void *u) {
    sink *s = u;
    size_t len = sz * n;
    /* a new status line (redirect / 100-continue) resets per-response headers */
    if (len >= 5 && !strncmp(p, "HTTP/", 5)) {
        for (int i = 0; i < s->resp->set_cookie_count; i++) free(s->resp->set_cookies[i]);
        s->resp->set_cookie_count = 0;
    }
    fl_http_response_add_header_line(s->resp, p, len);
    return len;
}

static int curl_perform(void *user, const fl_http_request *req, fl_http_response *resp) {
    (void)user;
    memset(resp, 0, sizeof *resp);
    CURL *c = curl_easy_init();
    if (!c) { snprintf(resp->error, sizeof resp->error, "curl_easy_init failed"); return -1; }
    sink s = { {0}, resp, 16u << 20 };
    struct curl_slist *hl = NULL;
    for (int i = 0; i < req->header_count; i++) {
        fl_buf h = {0};
        fl_buf_printf(&h, "%s: %s", req->headers[i].name, req->headers[i].value ? req->headers[i].value : "");
        hl = curl_slist_append(hl, h.data);
        fl_buf_free(&h);
    }
    hl = curl_slist_append(hl, "Expect:");   /* no 100-continue round trip */

    curl_easy_setopt(c, CURLOPT_URL, req->url);
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, hl);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);   /* the API never needs redirects; never leak headers */
    curl_easy_setopt(c, CURLOPT_ACCEPT_ENCODING, "");
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https,http");
    curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, req->timeout_ms > 0 ? req->timeout_ms : 20000L);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT_MS, 10000L);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, on_body);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &s);
    curl_easy_setopt(c, CURLOPT_HEADERFUNCTION, on_header);
    curl_easy_setopt(c, CURLOPT_HEADERDATA, &s);
    /* never let curl add its own User-Agent: the caller sets the spoofed one */
    curl_easy_setopt(c, CURLOPT_USERAGENT, (char *)NULL);

    if (req->body) {
        curl_easy_setopt(c, CURLOPT_POST, 1L);
        curl_easy_setopt(c, CURLOPT_POSTFIELDS, req->body);
        curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)req->body_len);
    } else if (req->method && strcmp(req->method, "GET") != 0) {
        curl_easy_setopt(c, CURLOPT_CUSTOMREQUEST, req->method);
    }

    struct curl_blob blob;
    if ((req->tls == FL_TLS_CUSTOM_CA || req->tls == FL_TLS_NODE) && req->ca_pem && *req->ca_pem) {
        blob.data = (void *)req->ca_pem;
        blob.len = strlen(req->ca_pem);
        blob.flags = CURL_BLOB_COPY;
        curl_easy_setopt(c, CURLOPT_CAINFO_BLOB, &blob);
    }
    if (req->tls == FL_TLS_NODE) curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 0L);
    if (req->insecure) {
        curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 0L);
    }
    if (req->pinned_key && *req->pinned_key) curl_easy_setopt(c, CURLOPT_PINNEDPUBLICKEY, req->pinned_key);
    if (req->proxy && *req->proxy) {
        /* upstream proxy (chaining): socks5h:// = names resolved by the proxy;
         * http:// = CONNECT tunnel (the TLS session stays end to end) */
        curl_easy_setopt(c, CURLOPT_PROXY, req->proxy);
        curl_easy_setopt(c, CURLOPT_HTTPPROXYTUNNEL, 1L);
        curl_easy_setopt(c, CURLOPT_NOPROXY, "");
        if (req->proxy_user) {
            curl_easy_setopt(c, CURLOPT_PROXYUSERNAME, req->proxy_user);
            curl_easy_setopt(c, CURLOPT_PROXYPASSWORD, req->proxy_pass ? req->proxy_pass : "");
        }
    }

    CURLcode rc = curl_easy_perform(c);
    int ret = 0;
    if (rc != CURLE_OK) {
        snprintf(resp->error, sizeof resp->error, "%s", curl_easy_strerror(rc));
        ret = -1;
        resp->status = 0;
    } else {
        long code = 0;
        curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
        resp->status = code;
    }
    resp->body_len = s.body.len;
    resp->body = fl_buf_steal(&s.body);
    curl_slist_free_all(hl);
    curl_easy_cleanup(c);
    return ret;
}

fl_transport fl_http_curl_transport(void) {
    fl_transport t = { curl_perform, NULL };
    return t;
}
