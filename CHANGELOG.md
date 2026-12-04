# Changelog

## Unreleased

### Added
- QR-code login and third-party SSO with PKCE (polling flows in the window
  and TUI; graphical QR code from the built-in `fl_qr` encoder, SSO accepts
  a pasted `corplink://` callback), plus post-login EULA check/sign with
  tolerant parsing that never blocks login. Response schemas still need
  live-tenant verification.
- Proxy mode: SOCKS5 UDP ASSOCIATE relay, IPv6 through the tunnel, IP
  fragment reassembly and outbound fragmentation, TCP SACK, window scaling
  and Reno-style congestion control in the user-space stack.
- DNS proxy also serves TCP; split-domain answers teach dynamic-domain
  routes (`/32`s into the tunnel, removed on disconnect).
- 0x81 detect ping sent on connect and with each report (RTT/loss stats,
  ranking helper), MTU probing helpers, and server-pushed route/DNS/MTU
  changes applied from `/vpn/report` replies.
- CI workflow (`.github/workflows/ci.yml`); CMake project version now 0.3.0.
- Apache-2.0 `LICENSE` and `NOTICE`; CMake install rules for the binaries
  and docs.

### Fixed
- Login session persistence: the session is now saved before the best-effort
  signing-rules fetch after sign-in (a 101 from that fetch used to clear
  `logged_in` before the save, so every launch asked for a password again),
  a transient failure of the startup session check no longer destroys the
  saved session, configs that saved cookies but lost the `logged_in` flag
  resume from the cookies, auth cookies set without a `Path` attribute reach
  `/api/info/ping`, save failures are reported instead of silent, and the
  final session state is persisted on exit (window and TUI).

## 0.3.0 (unreleased): phase F3

### Added
- Selectable reported OS: Windows (default), macOS, Android, each a coherent
  spoof profile (UA, os fields, brand/model/soc, build number, device-name
  style, query-parameter set). Config `spoof.os`, a selector on the
  company-code and login screens, `--os` in the TUI. Every field is still
  overridable. No real system information for any choice; `smac` never sent.
- Proxy mode (`vpn_mode: "proxy"`): local SOCKS5 + HTTP proxy on a
  configurable port (`proxy_port`, `proxy_listen`), carried through the
  WireGuard tunnel by a user-space IPv4 TCP/UDP stack (`fl_netstack`,
  `fl_proxy`); tunnel DNS for split domains; Split = VPN routes through the
  tunnel, the rest direct (`proxy_direct`). No root.
- Upstream proxy / chaining (`upstream_proxy`, socks5/http, optional auth):
  tenant/node HTTPS through libcurl's proxy, the WG-over-TCP transport
  through SOCKS5 CONNECT / HTTP CONNECT (`fl_upstream`); UDP and AUTO forced
  to TCP.
- `fl_api_vpn_mfa_verify` / `fl_api_vpn_mfa_send` / `fl_api_mfa_types`.
- Tests: `f3login`, `upstream`, `netstack`, `proxymode`; `spoof` now runs for
  every profile; `ui_headless` renders the new controls.

### Changed (login wire details from the user's reference client)
- Screen order: company code -> e-mail + password -> MFA -> VPN home;
  default `account_type` `email`.
- No query parameters on 3.2.16 login calls; `os`/`os_version` only on MFA
  calls; `language` only on `/api/match`.
- `next.action = "main"` means signed in (was: back to the chooser).
- Double-envelope replies (`data` as a JSON string) are parsed.
- `admin-csrf-token`, `Origin`, `Referer` and `Accept-Language` headers.
- VPN OTP is verified with `/api/mfa/code/verify` before `/vpn/conn`;
  `/vpn/conn` carries `sign_token`.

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
