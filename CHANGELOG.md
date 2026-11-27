# Changelog

## 0.1.0 (unreleased): phase F1

### Added
- Shared core library `fl_core`:
  - `fl_api`: request decoration with the spoofed Windows identity, the base
    query parameters and the User-Agent. It also covers the cookie jar,
    `csrf-token` echo, the server-time offset from `Date`, signing-rule
    lookup and the `Sign` header. It handles the response envelope and error
    codes, `/api/match` with fallback to `corplink.volcengine.cn`,
    `/api/info/ping`, the login endpoints, `/api/v1/config/client`
    (`signing_config`), `/api/vpn/list` and `/api/logout`.
  - `fl_login`: a `next.action` state machine. It covers password (AES), LDAP,
    RADIUS + challenge, TOTP, SMS/e-mail code, 2FA (mobile, email, otp,
    password), SelectUser, ChangeInitPassword/ForgetPassword (+ skip),
    OpenWebview and GoToLink. QR and SSO are TODO hooks.
  - `fl_crypto`: tenant key pin from a PEM key or cert, and PKCE helpers.
- The signing root secret is loaded from env `CORPLINK_SIGN_SECRET` or config
  `sign_secret` (`hex:`, `base64:` or raw). It is never in source.
- CUI window front-end, `corplink-cui`: company code, adaptive login, MFA/OTP,
  password change, RADIUS, account choice, a gateway table with Connect
  disabled until F2, and a background worker thread.
- Optional ANSI/termios terminal front-end, `corplink-tui`
  (`-DFL_BUILD_TUI=ON`).
- CMake/Ninja build: warnings are errors, libraries are linked by full path,
  there is a zig cc toolchain file, and CUI v1.4.0 comes via FetchContent.
- Tests:
  - crypto/sign KATs, cross-checked against an independent Python/openssl
    reference;
  - API and login tests against a mock transport;
  - a spoofing leak test and a source scan for system-info reads;
  - a headless CUI test using the software renderer;
  - an opt-in real-secret KAT.

- The CUI window links against the system `libX11.so.6` by full path. Xlib
  headers are found in `/workspace/tools/x11` or via `-DFL_X11_INCLUDE_DIR`.
  Without them the screens still build and `main.c` is compile-checked.

### Fixed (in the uncompiled first draft of the core)
- `fl_http.c` and `fl_http_curl.c` were missing `<stdio.h>`/`<stdlib.h>`
  includes, and `fl_config.c` had a shadowed variable.
