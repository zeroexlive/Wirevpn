/* fl_wg_dev.c - see fl_wg_dev.h */
#include "fl_wg_dev.h"
#include "fl_util.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define BUF_CAP (65536 + 64)

long long fl_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void set_err(fl_wg_dev *d, const char *msg) {
    pthread_mutex_lock(&d->mu);
    fl_strlcpy(d->st.error, msg, sizeof d->st.error);
    pthread_mutex_unlock(&d->mu);
}

static fl_wg_transport *active_tr(fl_wg_dev *d) { return d->tr[d->active]; }

static int tr_send(fl_wg_dev *d, const uint8_t *m, size_t n) {
    fl_wg_transport *t = active_tr(d);
    if (!t) return -1;
    int rc = t->send(t, m, n);
    if (rc && t->last_error[0]) set_err(d, t->last_error);
    return rc;
}

static void switch_proto(fl_wg_dev *d, const char *why) {
    if (d->proto != FL_WG_PROTO_AUTO || !d->tr[0] || !d->tr[1]) return;
    d->active ^= 1;
    d->hs_retries_on_active = 0;
    pthread_mutex_lock(&d->mu);
    d->st.using_tcp = d->active;
    d->st.proto_switches++;
    snprintf(d->st.error, sizeof d->st.error, "%s: switched to %s", why, d->active ? "TCP" : "UDP");
    pthread_mutex_unlock(&d->mu);
}

static void send_initiation(fl_wg_dev *d, long long now) {
    uint8_t m[FL_WG_INITIATION_LEN];
    if (fl_wg_create_initiation(&d->peer, now, m) == 0) tr_send(d, m, sizeof m);
}

static void send_packet(fl_wg_dev *d, long long now, const uint8_t *pkt, size_t n) {
    uint8_t *out = d->buf[0];
    long len = fl_wg_encrypt(&d->peer, now, pkt, n, out, BUF_CAP);
    if (len < 0) return;
    if (tr_send(d, out, (size_t)len) == 0 && n) {
        pthread_mutex_lock(&d->mu);
        d->st.tx_bytes += n;
        d->st.tx_packets++;
        pthread_mutex_unlock(&d->mu);
    }
}

static void queue_packet(fl_wg_dev *d, const uint8_t *pkt, size_t n) {
    if (d->queue_n == (int)FL_ARRAY_LEN(d->queue)) {          /* drop the oldest */
        free(d->queue[0]);
        memmove(d->queue, d->queue + 1, sizeof d->queue[0] * (FL_ARRAY_LEN(d->queue) - 1));
        memmove(d->queue_len, d->queue_len + 1, sizeof d->queue_len[0] * (FL_ARRAY_LEN(d->queue) - 1));
        d->queue_n--;
    }
    uint8_t *c = malloc(n);
    if (!c) return;
    memcpy(c, pkt, n);
    d->queue[d->queue_n] = c;
    d->queue_len[d->queue_n++] = n;
}

static void flush_queue(fl_wg_dev *d, long long now) {
    for (int i = 0; i < d->queue_n; i++) {
        send_packet(d, now, d->queue[i], d->queue_len[i]);
        free(d->queue[i]);
    }
    d->queue_n = 0;
}

static void handshake_done(fl_wg_dev *d, long long now) {
    d->hs_retries_on_active = 0;
    pthread_mutex_lock(&d->mu);
    d->st.handshakes++;
    d->st.handshake_ok = 1;
    d->st.gave_up = 0;
    d->st.last_handshake_unix = (long long)time(NULL);
    d->st.error[0] = 0;
    pthread_mutex_unlock(&d->mu);
    if (d->queue_n) flush_queue(d, now);
    else send_packet(d, now, NULL, 0);    /* keepalive confirms the session to the responder */
}

static void handle_msg(fl_wg_dev *d, long long now, const uint8_t *m, size_t n) {
    uint8_t *out = d->buf[1];
    switch (fl_wg_msg_type(m, n)) {
    case FL_WG_MSG_RESPONSE:
        if (fl_wg_consume_response(&d->peer, now, m, n) == 0) handshake_done(d, now);
        break;
    case FL_WG_MSG_INITIATION: {          /* the server re-keys */
        uint8_t r[FL_WG_RESPONSE_LEN];
        if (fl_wg_consume_initiation(&d->peer, now, m, n) == 0 && fl_wg_create_response(&d->peer, now, r) == 0)
            tr_send(d, r, sizeof r);
        break;
    }
    case FL_WG_MSG_COOKIE:
        fl_wg_consume_cookie(&d->peer, now, m, n);   /* next retransmit carries mac2 */
        break;
    case FL_WG_MSG_DATA: {
        long long before = d->peer.last_handshake_ms;
        long len = fl_wg_decrypt(&d->peer, now, m, n, out, BUF_CAP);
        if (len < 0) break;
        if (d->peer.last_handshake_ms != before) handshake_done(d, now);   /* we were the responder */
        size_t ip = fl_wg_ip_len(out, (size_t)len);
        if (ip && d->tun_fd >= 0) {
            if (write(d->tun_fd, out, ip) == (ssize_t)ip) {
                pthread_mutex_lock(&d->mu);
                d->st.rx_bytes += ip;
                d->st.rx_packets++;
                pthread_mutex_unlock(&d->mu);
            }
        }
        break;
    }
    case FL_WG_MSG_DETECT:
        if (fl_wg_detect_tracker_consume(&d->detect, m, n, now) == 1) {
            pthread_mutex_lock(&d->mu);
            d->st.detect_received = d->detect.received;
            d->st.detect_last_rtt_ms = d->detect.last_rtt_ms;
            pthread_mutex_unlock(&d->mu);
        }
        break;
    default:
        break;   /* junk is ignored */
    }
}

static void send_detect_ping(fl_wg_dev *d, long long now) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint8_t m[24];
    fl_wg_detect_tracker_ping(&d->detect, now, (uint64_t)ts.tv_sec, (uint32_t)ts.tv_nsec, m);
    if (tr_send(d, m, sizeof m) == 0) {
        pthread_mutex_lock(&d->mu);
        d->st.detect_sent = d->detect.sent;
        pthread_mutex_unlock(&d->mu);
    }
}

static void drain_transport(fl_wg_dev *d, int idx, long long now) {
    uint8_t *buf = d->buf[2];
    fl_wg_transport *t = d->tr[idx];
    if (!t) return;
    for (int i = 0; i < 256; i++) {
        long n = t->recv(t, buf, BUF_CAP);
        if (n <= 0) {
            if (n < 0 && t->last_error[0]) set_err(d, t->last_error);
            return;
        }
        handle_msg(d, now, buf, (size_t)n);
    }
}

static void drain_tun(fl_wg_dev *d, long long now) {
    uint8_t *buf = d->buf[2];
    for (int i = 0; i < 64; i++) {
        ssize_t n = read(d->tun_fd, buf, BUF_CAP);
        if (n <= 0) return;
        if (fl_wg_can_send(&d->peer, now)) send_packet(d, now, buf, (size_t)n);
        else queue_packet(d, buf, (size_t)n);
    }
}

static void run_timers(fl_wg_dev *d, long long now) {
    int act = fl_wg_timers(&d->peer, now, 1);
    if (act & FL_WG_ACT_HANDSHAKE_GAVE_UP) {
        pthread_mutex_lock(&d->mu);
        d->st.gave_up = 1;
        fl_strlcpy(d->st.error, "handshake did not complete (gave up after 90 s)", sizeof d->st.error);
        pthread_mutex_unlock(&d->mu);
        act |= FL_WG_ACT_SEND_INITIATION;   /* keep trying; the session layer decides to give up */
    }
    if (act & FL_WG_ACT_SESSION_DEAD) switch_proto(d, "no reply from gateway");
    if (act & FL_WG_ACT_SEND_INITIATION) {
        if (d->peer.hs == FL_WG_HS_INIT_SENT) {          /* retransmit: the last one got no answer */
            if (++d->hs_retries_on_active >= 1) switch_proto(d, "handshake timeout");
        }
        send_initiation(d, now);
    } else if (act & FL_WG_ACT_SEND_KEEPALIVE) {
        send_packet(d, now, NULL, 0);
    }
}

static void *dev_thread(void *arg) {
    fl_wg_dev *d = arg;
    send_initiation(d, fl_mono_ms());
    while (!d->stop) {
        struct pollfd pf[4];
        int np = 0, i_tun = -1, i_tr[2] = { -1, -1 };
        pf[np++] = (struct pollfd){ d->wake[0], POLLIN, 0 };
        if (d->tun_fd >= 0) { i_tun = np; pf[np++] = (struct pollfd){ d->tun_fd, POLLIN, 0 }; }
        for (int k = 0; k < 2; k++) {
            int fd = d->tr[k] ? d->tr[k]->pollfd(d->tr[k]) : -1;
            if (fd >= 0) { i_tr[k] = np; pf[np++] = (struct pollfd){ fd, POLLIN, 0 }; }
        }
        int pr = poll(pf, (nfds_t)np, 100);
        if (d->stop) break;
        long long now = fl_mono_ms();
        if (pr > 0) {
            for (int k = 0; k < 2; k++)
                if (i_tr[k] >= 0 && (pf[i_tr[k]].revents & (POLLIN | POLLERR | POLLHUP))) drain_transport(d, k, now);
            if (i_tun >= 0 && (pf[i_tun].revents & POLLIN)) drain_tun(d, now);
        } else {
            /* framed transports may hold whole frames already read */
            for (int k = 0; k < 2; k++) if (d->tr[k]) drain_transport(d, k, now);
        }
        if (d->detect_requested) {
            d->detect_requested = 0;
            send_detect_ping(d, now);
        }
        run_timers(d, now);
        pthread_mutex_lock(&d->mu);
        d->st.wire_tx = (d->tr[0] ? d->tr[0]->tx_bytes : 0) + (d->tr[1] ? d->tr[1]->tx_bytes : 0);
        d->st.wire_rx = (d->tr[0] ? d->tr[0]->rx_bytes : 0) + (d->tr[1] ? d->tr[1]->rx_bytes : 0);
        pthread_mutex_unlock(&d->mu);
    }
    return NULL;
}

int fl_wg_dev_start(fl_wg_dev *d, const fl_wg_peer *peer, int tun_fd, fl_wg_transport *udp,
                    fl_wg_transport *tcp, fl_wg_proto proto) {
    memset(d, 0, sizeof *d);
    d->peer = *peer;
    d->tun_fd = tun_fd;
    d->tr[0] = udp;
    d->tr[1] = tcp;
    d->proto = proto;
    d->active = (proto == FL_WG_PROTO_TCP || !udp) ? 1 : 0;
    d->st.using_tcp = d->active;
    fl_wg_detect_tracker_init(&d->detect, 1);
    d->st.detect_last_rtt_ms = -1;
    if (!d->tr[d->active]) return -1;
    for (int i = 0; i < 3; i++)
        if (!(d->buf[i] = malloc(BUF_CAP))) { for (int j = 0; j < i; j++) free(d->buf[j]); return -1; }
    if (pipe(d->wake)) { for (int j = 0; j < 3; j++) free(d->buf[j]); return -1; }
    if (tun_fd >= 0) fcntl(tun_fd, F_SETFL, fcntl(tun_fd, F_GETFL, 0) | O_NONBLOCK);
    pthread_mutex_init(&d->mu, NULL);
    if (pthread_create(&d->thread, NULL, dev_thread, d)) {
        close(d->wake[0]); close(d->wake[1]);
        pthread_mutex_destroy(&d->mu);
        return -1;
    }
    d->running = 1;
    return 0;
}

void fl_wg_dev_stop(fl_wg_dev *d) {
    if (!d->running) return;
    d->stop = 1;
    if (write(d->wake[1], "x", 1) < 0) { /* the 100 ms poll timeout ends the loop anyway */ }
    pthread_join(d->thread, NULL);
    close(d->wake[0]);
    close(d->wake[1]);
    for (int k = 0; k < 2; k++) fl_wg_transport_destroy(d->tr[k]);
    d->tr[0] = d->tr[1] = NULL;
    for (int i = 0; i < d->queue_n; i++) free(d->queue[i]);
    d->queue_n = 0;
    fl_wg_peer_wipe(&d->peer);
    for (int j = 0; j < 3; j++) { free(d->buf[j]); d->buf[j] = NULL; }
    pthread_mutex_destroy(&d->mu);
    d->running = 0;
}

int fl_wg_dev_send_detect_ping(fl_wg_dev *d) {
    if (!d->running) return -1;
    d->detect_requested = 1;
    if (write(d->wake[1], "d", 1) < 0) { /* the 100 ms poll timeout picks it up anyway */ }
    return 0;
}

void fl_wg_dev_stats(fl_wg_dev *d, fl_wg_stats *out) {
    if (!d->running) { memset(out, 0, sizeof *out); return; }
    pthread_mutex_lock(&d->mu);
    *out = d->st;
    pthread_mutex_unlock(&d->mu);
}

int fl_wg_dev_wait_handshake(fl_wg_dev *d, int timeout_ms) {
    long long end = fl_mono_ms() + timeout_ms;
    while (fl_mono_ms() < end) {
        fl_wg_stats s;
        fl_wg_dev_stats(d, &s);
        if (s.handshake_ok) return 1;
        struct timespec ts = { 0, 20 * 1000000L };
        nanosleep(&ts, NULL);
    }
    return 0;
}
