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
 * QR-code and third-party SSO login are poll-driven (FL_STEP_QR /
 * FL_STEP_SSO): start fetches the link/token to display, then the UI
 * calls the matching poll function every 2 s (QR) / 1 s (SSO) until the
 * step changes. Each poll is one short HTTP call, so the UI stays free
 * to draw the link between polls. After a successful login the UIs call
 * fl_login_eula_check() once (best effort, never blocks sign-in).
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
    FL_STEP_ERROR,
    FL_STEP_QR,               /* waiting for a QR scan; poll fl_login_qr_poll */
    FL_STEP_SSO               /* waiting for browser SSO; poll fl_login_sso_poll */
} fl_login_step;

/* first-factor methods offered on Linux */
typedef enum fl_login_method {
    FL_METHOD_PASSWORD = 0,     /* FeiLian account + password (AES) */
    FL_METHOD_OTP,              /* FeiLian account + TOTP as first factor */
    FL_METHOD_SMS,              /* code to mobile */
    FL_METHOD_EMAIL,            /* code to e-mail */
    FL_METHOD_LDAP,
    FL_METHOD_RADIUS,
    FL_METHOD_QR,               /* scan-code login (poll) */
    FL_METHOD_SSO,              /* third-party SSO with PKCE (poll / callback) */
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

    /* QR-code login (FL_STEP_QR) */
    char *qr_token;
    char *qr_url;             /* "<scan_code_login_url>?token=<t>" to render/show */
    long long qr_issued_at;   /* client-clock seconds; token refreshes after 60 s */

    /* third-party SSO (FL_STEP_SSO) */
    char **sso_aliases;       /* provider alias keys from /api/login/setting */
    int sso_alias_count;
    char *sso_alias;          /* provider in use */
    char *sso_token;          /* poll token from the link reply */
    char *sso_url;            /* login_url to open in a browser */
    long long sso_started_at; /* client-clock seconds; polling gives up after 300 s */
    int poll_active;          /* QR/SSO: the UI should keep polling */

    /* EULA check after login (fl_login_eula_check) */
    int eula_checked;
    int eula_unsigned;        /* unsigned agreements the server listed */
    int eula_signed;          /* agreements signed by the check */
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

/* QR-code login. Start fetches a token (GET /api/login/token) and moves
 * to FL_STEP_QR with qr_url to render/show. Poll is one
 * GET /api/login/token/check (result ensure/success/alert, parsed
 * tolerantly): success completes the login (next.action honoured),
 * ensure/pending keeps waiting, alert (expired/rejected) fetches a fresh
 * token. A token older than 60 s is refreshed instead of polled.
 * Call poll every ~2 s while step == FL_STEP_QR && poll_active. */
int fl_login_qr_start(fl_login *l);
int fl_login_qr_poll(fl_login *l);
/* fetch a fresh QR token now (the "refresh code" button) */
int fl_login_qr_refresh(fl_login *l);

/* Third-party SSO with PKCE. Start generates the verifier (kept in
 * client->pkce_verifier), GET /api/tpslogin/link?code_challenge=<S256>
 * (+alias_key), and moves to FL_STEP_SSO with sso_url to open in a
 * browser. Poll is one POST /api/tpslogin/token/check {token}; call it
 * every ~1 s while step == FL_STEP_SSO && poll_active. Alternatively
 * complete a corplink://login/callback?code&state&alias_key URL the
 * browser handed back (pasted, or via an OS handler) with
 * fl_login_sso_callback_url. alias_key NULL -> first known provider. */
int fl_login_sso_start(fl_login *l, const char *alias_key);
int fl_login_sso_poll(fl_login *l);
int fl_login_sso_callback_url(fl_login *l, const char *url);

/* EULA check/sign, called by the UIs once after a successful login
 * (step FL_STEP_DONE). Best effort and tolerant: reads
 * /api/v1/config/agreement + /api/v2/agreement/signlist, signs only
 * agreements the server clearly lists as unsigned
 * (POST /api/v2/agreement/sign), and never blocks or undoes the login:
 * any error leaves step/logged_in untouched and still returns FL_OK.
 * Results land in eula_checked/eula_unsigned/eula_signed. */
int fl_login_eula_check(fl_login *l);

/* Server logout + local session clear. */
int fl_login_logout(fl_login *l);

/* exposed for tests: apply a data.next object */
int fl_login_apply_next(fl_login *l, const cJSON *next);

#endif
