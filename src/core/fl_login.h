/* fl_login.h - login state machine (SPEC_CLIENT_API.md §4).
 *
 * The server drives the flow: every first- and second-factor call answers
 * with data.next, and the client dispatches on next.action:
 *
 *   main               -> signed in, main layout               (FL_STEP_DONE)
 *                         (F3, per the user's reference client; F1 had
 *                          read it as "back to the chooser")
 *   2FA                -> second factor, auth_list[]           (FL_STEP_MFA)
 *   ChangeInitPassword -> set a new password (maybe skippable) (FL_STEP_CHANGE_PASSWORD)
 *   ForgetPassword     -> same screen, not skippable           (FL_STEP_CHANGE_PASSWORD)
 *   RadiusChallenge    -> RADIUS challenge input               (FL_STEP_RADIUS_CHALLENGE)
 *   SelectUser         -> pick one of several accounts         (FL_STEP_SELECT_USER)
 *   OpenWebview        -> page the user must open in a browser (FL_STEP_WEBVIEW)
 *   ForgetPasswordAuth -> not supported here                   (FL_STEP_ERROR)
 *   GoToLink           -> link "LoginPage": back to chooser; else login complete (FL_STEP_DONE)
 *
 * Every call is blocking (HTTP). The UIs run them on a worker thread and
 * read the struct only when no call is in flight. */
#ifndef FL_LOGIN_H
#define FL_LOGIN_H

#include "fl_api.h"

typedef enum fl_login_step {
    FL_STEP_NEED_COMPANY = 0,   /* no tenant yet: ask for the company code */
    FL_STEP_CHOOSE,             /* first factor: methods from /api/login/setting */
    FL_STEP_CODE_SENT,          /* SMS / e-mail first-factor code was sent: ask for it */
    FL_STEP_MFA,                /* second factor */
    FL_STEP_CHANGE_PASSWORD,
    FL_STEP_RADIUS_CHALLENGE,
    FL_STEP_SELECT_USER,
    FL_STEP_WEBVIEW,
    FL_STEP_DONE,
    FL_STEP_ERROR
} fl_login_step;

/* first-factor methods offered on Linux (QR / SSO are TODO hooks) */
typedef enum fl_login_method {
    FL_METHOD_PASSWORD = 0,     /* FeiLian account + password (AES) */
    FL_METHOD_OTP,              /* FeiLian account + TOTP as first factor */
    FL_METHOD_SMS,              /* code to mobile */
    FL_METHOD_EMAIL,            /* code to e-mail */
    FL_METHOD_LDAP,
    FL_METHOD_RADIUS,
    FL_METHOD_QR,               /* TODO hook */
    FL_METHOD_SSO,              /* TODO hook */
    FL_METHOD_COUNT
} fl_login_method;

typedef struct fl_login_user { char *uid, *name, *detail; } fl_login_user;

typedef struct fl_login {
    fl_client *c;               /* borrowed */
    fl_login_step step;
    fl_login_step prev_step;
    int last_code;              /* code of the last call */
    char message[512];          /* last server / client message for the UI */

    /* /api/login/setting */
    int method_enabled[FL_METHOD_COUNT];
    char *login_name;           /* tenant's label for the FeiLian method */
    char *ldap_name;
    char **account_types;       /* subset of userid,email,mobile */
    int account_type_count;
    int otp_times;              /* wrong-code attempts before the help text, default 2 */
    char *last_user;

    /* current account / pending code login */
    char *account;
    char *account_type;
    char *code_channel;         /* mobile|email while FL_STEP_CODE_SENT */

    /* 2FA */
    char **mfa_types;           /* auth_list[]: mobile,email,otp,password,passkey */
    int mfa_count;
    char *mfa_email, *mfa_mobile;
    int mfa_sent;               /* a code has been sent for the selected type */
    int wrong_code_count;

    /* change password */
    char *password_rule;
    int can_skip;
    int is_forget;

    /* select user */
    fl_login_user *users;
    int user_count;

    /* OpenWebview / GoToLink */
    char *link;
} fl_login;

void fl_login_init(fl_login *l, fl_client *c);
void fl_login_free(fl_login *l);
const char *fl_login_step_name(fl_login_step s);
const char *fl_login_method_name(fl_login_method m);

/* Company code ("<code>" or "<code>/<unit>") -> /api/match, then settings. */
int fl_login_set_company(fl_login *l, const char *code);
/* GET /api/login/setting and move to FL_STEP_CHOOSE (or DONE when the stored
 * session still answers /api/info/ping). */
int fl_login_start(fl_login *l);

/* first factor. Primary path (as the real app): company code, then
 * e-mail + password: fl_login_password(l, FL_METHOD_PASSWORD, "email", ...).
 * account_type NULL -> "email". LDAP / RADIUS / OTP / SMS / e-mail code stay
 * available. */
int fl_login_password(fl_login *l, fl_login_method m, const char *account_type, const char *account,
                      const char *password);
int fl_login_totp(fl_login *l, const char *account_type, const char *account, const char *code);
int fl_login_code_send(fl_login *l, fl_login_method m, const char *account);   /* SMS / EMAIL */
int fl_login_code_verify(fl_login *l, const char *code);

/* second factor */
int fl_login_mfa_send(fl_login *l, const char *mfa_type);
int fl_login_mfa_verify(fl_login *l, const char *mfa_type, const char *code);

/* other steps */
int fl_login_select_user(fl_login *l, int index);
int fl_login_change_password(fl_login *l, const char *new_password);
int fl_login_skip_change_password(fl_login *l);
int fl_login_radius_answer(fl_login *l, const char *answer);
int fl_login_back(fl_login *l);   /* back to the method chooser */

/* TODO hooks (not implemented in phase F1, see README):
 *  - QR login: GET /api/login/token -> render "<scan_code_login_url>?token=<t>",
 *    poll GET /api/login/token/check?token=&login_scene= every 2 s
 *    (result ensure/success/alert), refresh after 60 s.
 *  - SSO: GET /api/tpslogin/link?code_challenge=<S256> (fl_pkce_*), open
 *    login_url in the system browser, then either poll
 *    POST /api/tpslogin/token/check {token} every 1 s, or receive
 *    corplink://login/callback?code&state&alias_key and
 *    POST /api/tpslogin/device/callback {code,state,alias_key,code_verifier}.
 * Both return FL_ERR_STATE with a message today. */
int fl_login_qr_start(fl_login *l);
int fl_login_sso_start(fl_login *l, const char *alias_key);

/* Server logout + local session clear. */
int fl_login_logout(fl_login *l);

/* exposed for tests: apply a data.next object */
int fl_login_apply_next(fl_login *l, const cJSON *next);

#endif
