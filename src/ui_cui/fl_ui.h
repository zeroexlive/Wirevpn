/* fl_ui.h - CUI window front-end screens (immediate mode).
 *
 * Screens follow the login state machine (fl_login.h):
 *   company code -> adaptive login (methods from /api/login/setting) ->
 *   code / MFA / password change / RADIUS / account select -> gateway list.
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
#include "fl_worker.h"

typedef enum fl_job_kind {
    FL_JOB_NONE = 0, FL_JOB_COMPANY, FL_JOB_START, FL_JOB_PASSWORD, FL_JOB_TOTP, FL_JOB_CODE_SEND,
    FL_JOB_CODE_VERIFY, FL_JOB_MFA_SEND, FL_JOB_MFA_VERIFY, FL_JOB_SELECT, FL_JOB_CHANGE_PW, FL_JOB_SKIP_PW,
    FL_JOB_RADIUS, FL_JOB_VPN_LIST, FL_JOB_LOGOUT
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
    char job_a[256], job_b[256], job_c[256];

    /* UI-owned copies, refreshed after each job, safe to draw while busy */
    char tenant_label[256];
    char status[512];
    char warn[256];

    /* inputs */
    char in_company[128];
    char in_account[256];
    char in_secret[256];      /* password / code; wiped after submit */
    char in_secret2[256];     /* confirm new password */
    char in_code[32];
    int method_tab;           /* index into the visible method list */
    int account_type_idx;
    int mfa_idx;

    /* gateways */
    fl_vpn_list vpn;
    int vpn_loaded;
    int vpn_selected;
} fl_ui_state;

/* config_path NULL = default location */
int  fl_ui_init(fl_ui_state *s, const char *config_path, fl_transport tr, char *err, size_t errcap);
void fl_ui_shutdown(fl_ui_state *s);
/* draw one frame of the whole window content */
void fl_ui_frame(cui_ctx *ui, fl_ui_state *s);

#endif
