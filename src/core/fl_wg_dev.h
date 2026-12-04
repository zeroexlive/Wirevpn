/* fl_wg_dev.h - the WireGuard data plane: one thread that moves IP packets
 * between a TUN fd and a WireGuard transport, runs the handshake and the
 * protocol timers, and switches UDP <-> TCP in AUTO mode.
 *
 * The TUN side is just an fd carrying one raw IP packet per read/write
 * (IFF_TUN|IFF_NO_PI), so the tests use a socketpair instead of a real TUN.
 *
 * AUTO mode (protocol_mode 2, SPEC_VPN §1.5): starts on UDP; a handshake that
 * gets no answer within one REKEY_TIMEOUT, or a session that goes silent
 * (data sent, nothing back for 15 s), moves to the other transport. This is a
 * simplification of the vendor's probe-and-threshold scheme
 * (protocol_detect_config), whose thresholds are server-driven. */
#ifndef FL_WG_DEV_H
#define FL_WG_DEV_H

#include <pthread.h>
#include <stdint.h>

#include "fl_wg_noise.h"
#include "fl_wg_transport.h"

typedef enum fl_wg_proto { FL_WG_PROTO_UDP = 0, FL_WG_PROTO_TCP = 1, FL_WG_PROTO_AUTO = 2 } fl_wg_proto;

typedef struct fl_wg_stats {
    uint64_t tx_bytes, rx_bytes;     /* inner IP bytes through the tunnel */
    uint64_t tx_packets, rx_packets;
    uint64_t wire_tx, wire_rx;       /* transport bytes incl. WireGuard overhead */
    uint64_t handshakes;             /* completed handshakes */
    long long last_handshake_unix;   /* wall clock, 0 = never */
    int handshake_ok;                /* at least one handshake completed */
    int using_tcp;                   /* active transport */
    int proto_switches;
    int gave_up;                     /* REKEY_ATTEMPT_TIME elapsed without a handshake */
    uint64_t detect_sent, detect_received;   /* 0x81 detect pings (on request) */
    long long detect_last_rtt_ms;    /* -1 = no reply yet */
    char error[160];
} fl_wg_stats;

typedef struct fl_wg_dev {
    pthread_t thread;
    pthread_mutex_t mu;
    int running;
    volatile int stop;
    int wake[2];
    int tun_fd;                       /* not owned */
    fl_wg_transport *tr[2];           /* [0] udp, [1] tcp (either may be NULL); owned */
    int active;                       /* index into tr */
    fl_wg_proto proto;
    int hs_retries_on_active;
    volatile int detect_requested;    /* set by fl_wg_dev_send_detect_ping */
    fl_wg_detect_tracker detect;      /* owned by the thread while running */
    fl_wg_peer peer;                  /* owned by the thread while running */
    fl_wg_stats st;                   /* guarded by mu */
    /* packets waiting for a session */
    uint8_t *queue[16];
    size_t queue_len[16];
    int queue_n;
    uint8_t *buf[3];                  /* scratch: encrypt out, decrypt out, receive */
} fl_wg_dev;

/* Start the data plane. `peer` must be initialised (fl_wg_peer_init) and is
 * copied. Ownership of udp/tcp passes to the device (NULL for an absent one;
 * the proto decides which is used first). The first initiation is sent at once.
 * Returns 0 on success. */
int  fl_wg_dev_start(fl_wg_dev *d, const fl_wg_peer *peer, int tun_fd, fl_wg_transport *udp,
                     fl_wg_transport *tcp, fl_wg_proto proto);
/* stop the thread, wipe keys, destroy the transports */
void fl_wg_dev_stop(fl_wg_dev *d);
void fl_wg_dev_stats(fl_wg_dev *d, fl_wg_stats *out);
/* Ask the data-plane thread to send one 0x81 detect ping on the active
 * transport; a matching reply updates detect_* in the stats. Thread-safe.
 * Returns 0 when queued, -1 when not running. Callers decide the cadence
 * (whether the gateway answers at all is a live-tenant question). */
int  fl_wg_dev_send_detect_ping(fl_wg_dev *d);
/* wait for the first completed handshake; 1 done, 0 timeout */
int  fl_wg_dev_wait_handshake(fl_wg_dev *d, int timeout_ms);
/* monotonic ms (shared clock for the VPN code) */
long long fl_mono_ms(void);

#endif
