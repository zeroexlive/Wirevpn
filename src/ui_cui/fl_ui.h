/* fl_ui.h - CUI window front-end screens (immediate mode).
 *
 * Screens follow the real app and the login state machine (fl_login.h):
 *   company code (+ reported-OS selector) -> e-mail + password (other
 *   tenant methods as tabs) -> MFA when the server demands it (and the
 *   other server-driven steps) -> VPN home: gateway list, VPN/Proxy mode,
 *   connect.
 * Every core call runs on the background worker (fl_worker.h); while a job
 * is in flight the UI draws a busy view and touches no shared core state.
 *
 * This file only needs <cui/cui.h> (no window layer), so it builds and can
 * be driven headless; main.c adds the window (cui_app). */
#ifndef FL_UI_H
#define FL_UI_H

#include <cui/cui.h>

#include "fl_api.h"
#include "fl_login.h"
#include "fl_vpn.h"
#include "fl_worker.h"

typedef enum fl_job_kind {
    FL_JOB_NONE = 0, FL_JOB_COMPANY, FL_JOB_START, FL_JOB_PASSWORD, FL_JOB_TOTP, FL_JOB_CODE_SEND,
    FL_JOB_CODE_VERIFY, FL_JOB_MFA_SEND, FL_JOB_MFA_VERIFY, FL_JOB_SELECT, FL_JOB_CHANGE_PW, FL_JOB_SKIP_PW,
    FL_JOB_RADIUS, FL_JOB_VPN_LIST, FL_JOB_LOGOUT,
    FL_JOB_VPN_CONNECT, FL_JOB_VPN_DISCONNECT,
    FL_JOB_QR_START, FL_JOB_QR_POLL, FL_JOB_QR_REFRESH,
    FL_JOB_SSO_START, FL_JOB_SSO_POLL, FL_JOB_SSO_CALLBACK,
    FL_JOB_EULA
} fl_job_kind;

typedef struct fl_ui_state {
    fl_config cfg;
    fl_client client;
    fl_login login;
    fl_worker worker;
    int worker_ok;

    /* job parameters (owned by the worker while busy) */
    fl_job_kind job;
    int job_rc;
    int job_method;
    int job_index;
    char job_a[1024], job_b[256], job_c[256];   /* job_a: account / alias / callback URL */

    /* UI-owned copies, refreshed after each job, safe to draw while busy */
    char tenant_label[256];
    char status[512];
    char warn[256];
    char poll_link[1024];     /* QR/SSO link to keep showing while a poll job runs */
    long long poll_next;      /* unix seconds: next automatic QR/SSO poll */

    /* inputs */
    char in_company[128];
    char in_account[256];
    char in_secret[256];      /* password / code; wiped after submit */
    char in_secret2[256];     /* confirm new password */
    char in_code[32];
    int method_tab;           /* index into the visible method list */
    int account_type_idx;
    int mfa_idx;
    int sso_idx;              /* index into login.sso_aliases */
    char in_callback[1024];   /* pasted corplink:// SSO callback URL */

    /* gateways */
    fl_vpn_list vpn;
    int vpn_loaded;
    int vpn_selected;

    /* tunnel (phase F2). fl_vpn_status_get is thread-safe, so the status
     * panel is drawn even while the worker runs connect/disconnect. */
    fl_vpn tunnel;
    int tunnel_ok;
    int conn_index;           /* gateway being connected (index into vpn) */
    int mode_idx;             /* 0 Split, 1 Full */
    int proto_idx;            /* 0 gateway default, 1 UDP, 2 TCP, 3 Auto */
    char in_otp[32];
    /* F3 */
    int os_idx;               /* reported OS: fl_os_kind */
    int vmode_idx;            /* 0 VPN (TUN), 1 Proxy (local SOCKS5/HTTP) */
    char in_proxy_port[8];
    char in_upstream[256];    /* upstream proxy URL (chaining), "" = direct */
    fl_vpn_opts *test_opts;   /* tests: replaces the privileged pieces (NULL in the app) */
} fl_ui_state;

/* config_path NULL = default location */
int  fl_ui_init(fl_ui_state *s, const char *config_path, fl_transport tr, char *err, size_t errcap);
void fl_ui_shutdown(fl_ui_state *s);
/* draw one frame of the whole window content */
void fl_ui_frame(cui_ctx *ui, fl_ui_state *s);
/* what the Connect / Disconnect buttons do: queue the job on the worker.
 * Return -1 when the worker is busy or nothing is selected. */
int  fl_ui_connect_selected(fl_ui_state *s);
int  fl_ui_disconnect(fl_ui_state *s);
/* human summary of the tunnel (shared with the TUI) */
void fl_ui_tunnel_summary(const fl_vpn_status *st, char *out, size_t cap);

#endif
