# Changelog

## 0.2.0 (unreleased): phase F2, VPN tunnel

### Added
- `fl_wg_crypto`: X25519, ChaCha20-Poly1305, HChaCha20/XChaCha20-Poly1305
  (from OpenSSL's raw ChaCha20 keystream), BLAKE2s, HMAC-BLAKE2s, keyed
  BLAKE2s-128, TAI64N. OpenSSL EVP only; no new dependency.
- `fl_wg_noise`: Noise_IKpsk2 initiator and responder with a selectable
  identifier (`v2` -> CorpLink), PSK, MAC1/MAC2, cookie replies, transport
  data with a 2048-bit replay window, rekey/keepalive/give-up timers, and
  the 0x81 detect-ping codec.
- `fl_wg_transport`: pluggable UDP, WG-over-TCP (LE u32 framing, lazy 1 s
  dial, 10 s write / 12 s read deadlines) and fd transports.
- `fl_wg_dev`: data-plane thread (TUN fd <-> transport), packet queue during
  handshakes, AUTO UDP->TCP switching, stats.
- `fl_netcfg`: `utun` via TUNSETIFF, `ip` shell-outs through an injectable
  runner, `nmcli device delete utun`, split/full routes, protected routes via
  the original gateway, rollback, reverse teardown.
- `fl_dns`: UDP DNS proxy with split-domain forwarding; resolv.conf
  install/restore incl. symlinks.
- `fl_vpn_api`: `/vpn/ping`, `/vpn/conn`, `/vpn/report`; `FL_HOST_NODE`
  requests share the tenant jar and send `jwt-token`.
- `fl_vpn`: connect/disconnect orchestration, 1010 retry, 3002 OTP,
  60 s reports, thread-safe status, client lock shared with the UI.
- CUI: Connect (mode, transport, OTP), VPN status panel, Disconnect;
  sign-out disconnects first; closing the window disconnects.
- TUI: Connect / Live status / Disconnect; clean teardown on signals.
- Tests: `wg`, `wg_vectors_ref` (tests/ref/wg_ref.py), `framing`, `wgdev`,
  `vpnapi`, `net`, `dns`, `vpn`, and a connect/disconnect pass in
  `ui_headless`.

### Fixed
- The UI no longer reloads the gateway list after VPN jobs.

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
