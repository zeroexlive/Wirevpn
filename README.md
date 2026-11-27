# corplink-c

A clean-room client for FeiLian / CorpLink (Volcengine) written in C, with a
[CUI](https://github.com/yappologistic/CUI) window front-end.

It was built only from behavioural specifications of the official Linux
client v3.2.16 (`SPEC_CLIENT_API.md`, `SPEC_VPN.md`). It contains no
proprietary code. Phase F1 covers company activation, sign-in, the gateway
list and sign-out. Phase F2 adds the VPN tunnel: a user-space WireGuard
implementation with the CorpLink Noise identifier, UDP and WG-over-TCP
transports, the `utun` TUN device, routes, and a local DNS proxy.

## Status

| Area | State |
|---|---|
| Company activation (`/api/match`, `isealsuite.com` first, then `volcengine.cn`; `code/unit` input) | done |
| Request decoration (base query params, User-Agent, cookie jar, `csrf-token`, server-time offset from `Date`) | done |
| Request signing (`Sign: v1;…`, HKDF + HMAC-SHA256, rules from `signing_config` or the local defaults 510/542) | done; needs the root secret, see below |
| Tenant TLS: custom CA from `self_signed_cert`, key pin from `public_key` (PEM key/cert or `sha256//`) | done; the pin format is unverified |
| Login state machine on `next.action`: password (AES), LDAP, RADIUS + challenge, TOTP, SMS/e-mail code, 2FA (`mobile`, `email`, `otp`, `password`), SelectUser, ChangeInitPassword / ForgetPassword (+ skip), OpenWebview, GoToLink | done |
| QR-code login, third-party SSO (PKCE helpers are in place) | TODO hooks (`fl_login_qr_start`, `fl_login_sso_start`) |
| EULA check/sign after login | TODO (see open questions) |
| Gateway list (`/api/vpn/list`) | done |
| Logout (`/api/logout?logout_all=false&code=…`) | done |
| CUI window: company code, adaptive login, MFA/OTP, gateway table, background worker | done |
| Optional ANSI/termios terminal UI (`-DFL_BUILD_TUI=ON`) | done |
| **F2** `/vpn/ping`, `/vpn/conn` (fresh X25519 key per connect, 1010 = retry with a new key, 3002 = OTP prompt), signed with mask 542 | done, unit-tested against the mock |
| **F2** WireGuard Noise_IKpsk2 (CorpLink `v2` identifier or stock), PSK, MAC1/MAC2 + cookie replies, transport keys, replay window, rekey/keepalive timers (persistent keepalive 25 s) | done, known-answer + two-endpoint tests |
| **F2** Transports: UDP, WG-over-TCP (LE u32 framing), AUTO (UDP, switch on handshake/session timeout) | done, tested over socketpairs |
| **F2** TUN `utun` (TUNSETIFF) + `ip` shell-outs: MTU, address, split/full routes, gateway-protected routes, rollback on failure | commands unit-tested (recorded); real TUN only compile-tested |
| **F2** DNS proxy on 127.0.0.1:53 (split domains -> `vpn_dns`), `/etc/resolv.conf` rewrite + restore (incl. symlinks) | tested on unprivileged ports / temp files |
| **F2** `/vpn/report` type 100 every 60 s, type 101 on disconnect | done, tested |
| **F2** CUI Connect/Disconnect + live status panel; TUI connect/status/disconnect | done; window path tested headless |
| Vendor extras: 0x81 detect-ping ranking, MTU probing, server-pushed route/DNS changes, dynamic-domain routes, central DNS, SPA knock, auto-disconnect policies, DNS over TCP | not implemented (packet codec for 0x81 only) |

## Reports as Windows: no real system information is sent

Every request says it comes from a Windows CorpLink 3.2.16 install:

- User-Agent: `CorpLink/3.2.16 (windows; Windows 10.0.19045; en)`
- Query parameters on every call: `os=Windows`, `os_version=10.0.19045`,
  `os_release=Windows 10 Pro`, `brand=LENOVO`, `model=ThinkPad T14 Gen 2`,
  `soc=x86_64`, `client_source=FeiLian`, `app_version=3.2.16`,
  `build_number=8362`, `language=en`, `timestamp`
- `device_id` is 32 random hex characters and `device_name` is a random
  `DESKTOP-XXXXXXX`. Both are generated once and stored in the config. They
  go out as cookies.

All defaults are in `src/core/fl_spoof.h`. You can override any of them
without rebuilding through the config's `spoof` object (keys: `app_version`,
`build_number`, `client_source`, `os`, `os_version`, `os_release`, `brand`,
`model`, `soc`, `language`, `ua_platform`, `ua_os_name`):

```json
"spoof": { "os_version": "10.0.22631", "model": "Surface Laptop 5" }
```

The client never reads anything about the real machine. There is no
`uname`, no `gethostname`, no `/etc/os-release`, no machine-id, no
DMI/MAC/`ifaddrs`, and no user name. Two tests enforce this:

- `no_sysinfo` scans `src/` for those calls.
- `spoof` runs a full login, gateway list and logout against the mock
  transport. It checks that every request carries the Windows UA and
  `os=Windows`, and that the real kernel release, host name, "linux",
  "aarch64" and distro names appear nowhere in any URL, header or body.

The Windows values are plausible defaults, not values observed from the
Windows client, which was not analysed. Adjust them if a tenant rejects them.

## Signing secret

Some endpoints (by default `/api/vpn/list` and `/vpn/conn`; the server can
change the list through `signing_config`) need a `Sign` header. That header
is derived from a root secret embedded in the official client. **The secret
is not in this source tree.** Supply it at run time, either through the
environment or the config:

```sh
export CORPLINK_SIGN_SECRET='hex:<hex bytes>'     # or base64:<…>, or raw text
```
```json
"sign_secret": "hex:<hex bytes>"
```

The environment variable wins over the config. Without a secret the request
still goes out without `Sign`, and the UI shows a warning. The server may
then answer code 11020003.

## Build

Requirements: CMake ≥ 3.16, Ninja, a C11 compiler, libcurl, OpenSSL 3, and
for the window: Xlib headers + libX11. CUI v1.4.0 is fetched with
FetchContent.

In this workspace (zig cc, no dev symlinks, so the libraries are linked by
full path). The Xlib headers come from the Debian trixie packages
`libx11-dev 2:1.8.12-1` and `x11proto-dev 2024.1-1`, unpacked with `dpkg -x`
into `/workspace/tools/x11` (CMake looks there by default). The library
itself is the system `libX11.so.6`.

```sh
export PATH=/workspace/tools/cmake-venv/bin:$PATH
cmake -S . -B build -G Ninja \
      -DCMAKE_TOOLCHAIN_FILE=cmake/zig-aarch64-linux.cmake \
      -DFL_BUILD_TUI=ON
ninja -C build
ctest --test-dir build --output-on-failure
```

On a normal distribution, drop the toolchain file. `find_library` /
`find_path` locate the system libraries and headers.

| Option | Default | |
|---|---|---|
| `FL_BUILD_GUI` | ON | CUI window `corplink-cui`. Without X11 headers, the screens library is built, `main.c` is only compiled, and the executable is skipped (with a CMake warning) |
| `FL_BUILD_TUI` | OFF | terminal front-end `corplink-tui` |
| `FL_BUILD_TESTS` | ON | unit + headless UI tests |
| `FL_WARNINGS_AS_ERRORS` | ON | `-Wall -Wextra -Wshadow … -Werror` |
| `FL_CURL_LIB`, `FL_CRYPTO_LIB`, `FL_SSL_LIB`, `FL_X11_LIB` | found | full paths to the `.so` files |
| `FL_CURL_INCLUDE_DIR`, `FL_OPENSSL_INCLUDE_DIR`, `FL_OPENSSL_COMMON_INCLUDE_DIR`, `FL_X11_INCLUDE_DIR` | found | header directories |

## VPN (phase F2)

Connect sequence (SPEC_VPN.md §7): privilege check, `GET /vpn/ping`, a fresh
X25519 keypair, `POST https://<node>:<api_port>/vpn/conn` (Windows-spoofed
query and UA, tenant cookies, `jwt-token` = cookie `vpn-token`, `Sign` per
rule; local default mask 542). Then the TUN `utun` is created, given the
address, MTU and routes, the DNS proxy starts and `/etc/resolv.conf` points
at it. The WireGuard data plane starts and the client waits for the
handshake (6 s, 12 s in AUTO). Afterwards `/vpn/report` type 100 goes out
every 60 s. Disconnect sends type 101 and undoes everything in reverse.

- Noise identifier: `protocol_version` `"v2"` selects
  `CorpLink v1 vpn@feilian-----------`; anything else uses the stock
  WireGuard identifier.
- Routes: Split uses `vpn_route_split` / `v6_route_split`. Full uses
  `vpn_route_full`; a `0.0.0.0/0` (or an empty list) becomes `0.0.0.0/1` +
  `128.0.0.0/1`. The gateway IP and `exclude_route` /
  `vpn_global_exclude.ips` go via the original default gateway, and the VPN
  DNS servers get a /32 into the tunnel. WireGuard AllowedIPs are always
  0/0, as in the vendor client.
- DNS: names under `vpn_dns_domain_split` go to `vpn_dns` (in Full mode, or
  with no split list, everything does). Other names go to the nameservers
  resolv.conf had before. resolv.conf is restored on disconnect. It is
  written 0644 (the vendor uses 0777).
- `smac` (the MAC of the real interface) is never sent.
- The default MTU is 1400 when `vpn_mtu` is absent (vendor default unknown).

### Privileges for a real connect

| Need | Why |
|---|---|
| `CAP_NET_ADMIN` | create `/dev/net/tun` device `utun`, `ip addr/link/route` |
| `CAP_NET_BIND_SERVICE` | DNS proxy on 127.0.0.1:53 |
| write access to `/etc` | replace `/etc/resolv.conf` (and restore it) |

Simplest is root (`sudo corplink-tui`). Note that `ip` runs as a child and
needs the capability too, so `setcap` on our binary alone is not enough
unless `ip` also has it; root is the supported setup. The checks run before
any request and fail with a clear message. If the process is killed with
SIGKILL, routes and resolv.conf are not restored: run `ip link del utun`
and put back resolv.conf by hand. SIGINT/SIGTERM/SIGHUP in the TUI, and
closing the window, disconnect cleanly.

## Run

```sh
corplink-cui [--config <path>]     # window
corplink-tui [--config <path>]     # terminal (optional build)
```

The config lives at `$XDG_CONFIG_HOME/corplink-c/config.json` (default
`~/.config/corplink-c/config.json`). Its directory is created 0700 and the
file is written 0600, atomically. It holds the tenant, the device identity,
the `spoof` overrides, the signing rules, the optional `sign_secret` and the
session cookies. Passwords are never stored. They are wiped from memory after
each request.

Flow: enter the company code (`acme` or `acme/<unit>`). Then sign in with one
of the methods the tenant offers. The screens follow the server's
`next.action` (second factor, password change, RADIUS challenge, account
choice). After sign-in the gateway table loads. Pick a gateway, the mode
(Split/Full) and the transport (gateway default/UDP/TCP/Auto), then
Connect. The VPN panel shows the state, the address, MTU, transport, bytes
and packets each way, handshake age and report counts, and offers
Disconnect. If the gateway answers 3002, an OTP field appears. All network
calls run on a background worker thread, so the window never blocks; the
status panel reads a thread-safe snapshot and refreshes every second.

The TUI offers Connect / Live status / Disconnect after sign-in, with the
same choices.

## Tests

`ctest` runs:

- `crypto`: digests; the password transform against `openssl enc` vectors;
  HKDF (RFC 5869 case 1); PKCE (RFC 7636 B); key pin against
  `openssl pkey | dgst`.
- `sign`: mask layout (510 / 542), canonical inputs, test-secret `Sign`
  vectors, and the wire shape of the earlier recorded vector.
- `util`, `cookies`
- `api`: `/api/match` fallback; decoration; envelope and error codes;
  gateway list; signing; `signing_config` rules; logout; secret loading.
- `login`: every `next.action` path; wrong-code counting; errors; hooks.
- `spoof`: see above.
- `vectors_ref`: `tests/ref/kat_ref.py`, an independent Python and openssl-CLI
  implementation. It recomputes every vector and compares it byte for byte
  with the C output.
- `sign_real_secret`: the same comparison with the real secret. It runs only
  when `CORPLINK_SIGN_SECRET` is set and is skipped otherwise.
- `ui_headless`: drives the CUI screens with the software renderer, keyboard
  events, the mock transport and the real worker thread. Set
  `FL_UI_SNAPSHOT_DIR` to get PNGs of every screen.
- `no_sysinfo`
- `wg`: identifiers; X25519, ChaCha20-Poly1305, HChaCha20 (draft-xchacha
  vector), XChaCha20-Poly1305; two C endpoints handshaking (CorpLink and
  stock identifiers, with and without PSK); data both ways, keepalive,
  replay, tampering, replayed initiation, bad MAC1, identifier and PSK
  mismatch; timers; 0x81 ping codec.
- `wg_vectors_ref`: `tests/ref/wg_ref.py` recomputes the handshake
  messages, transport keys, data/keepalive packets, a cookie reply and a
  MAC2-carrying initiation with its own pure-Python X25519, ChaCha20,
  Poly1305 and HChaCha20 (each checked first against the `openssl` CLI) and
  compares them byte for byte with the C output (17 vectors).
- `framing`: LE u32 framing, byte-at-a-time reassembly, bad lengths, the
  framed and datagram transports over socketpairs.
- `wgdev`: the data-plane thread with a socketpair TUN and an in-test
  gateway over UDP, TCP and AUTO (silent UDP, switch to TCP).
- `vpnapi`: `/vpn/conn` URL, query, body, headers and `Sign` (mask 542,
  MAC recomputed from the wire); response parsing; `/vpn/report`.
- `net`: `/proc/net/route` parsing, route/mask normalising, split/full
  plans, the exact `ip` command lines (recorded, not run), reverse
  teardown, rollback on failure.
- `dns`: QNAME parsing, domain matching, resolv.conf install/restore
  (file and symlink), the proxy routing to two fake upstreams.
- `vpn`: full `fl_vpn` connect (1010 retry) -> TUN traffic -> periodic
  reports -> disconnect (type 101, routes and resolv.conf restored), the 3002
  path, and the privilege refusal.
- `ui_headless` also connects and disconnects through the window's worker.

What is **not** tested here: a real TUN device, real `ip` commands, binding
port 53, the real `/etc/resolv.conf`, real UDP/TCP sockets to a gateway, and
anything against a live CorpLink gateway. The sandbox has no root.

## Layout

```
src/core/      fl_spoof.h fl_util fl_crypto fl_http fl_http_curl fl_config fl_api fl_login
               fl_wg_crypto fl_wg_noise fl_wg_transport fl_wg_dev (WireGuard)
               fl_netcfg (TUN/routes) fl_dns (proxy, resolv.conf) fl_vpn_api fl_vpn (session)
src/ui_cui/    fl_ui (screens), fl_worker (thread), main.c (window)
src/ui_tui/    main.c (optional terminal UI)
tests/         unit tests, mock transport, headless UI test, ref/kat_ref.py, ref/wg_ref.py, check_no_sysinfo.sh
third_party/   cJSON 1.7.18 (MIT)
cmake/         zig toolchain file
```

## Open questions (need a live tenant)

1. Which fields the Windows client puts in the UA and `os*` params, and
   whether tenants check them.
2. The HKDF `info` field (company code vs name) and the real
   `signing_config` masks.
3. The `public_key` pin format. Do VPN nodes' TLS certificates chain to the
   tenant CA?
4. The RADIUS challenge form fields (`code` is a guess) and the password-reset
   form fields.
5. Are the base query parameters expected on the login and user APIs too? They
   are sent on every call now, as the daemon does.
6. Does an unsigned EULA (`/api/v2/agreement/signlist`) block API use?
7. The response schema of `/api/v1/login*` beyond `data.next`.

VPN (F2), only a live gateway can settle these:

8. Does a real gateway complete the handshake with this client (identifier,
   PSK, MAC1)? Is `protocol_version` always `"v2"`?
9. The `mode` strings in `/vpn/conn` and `/vpn/report` (`Split`/`Full` is
   inferred), and whether `not_auto`/`export_id` are required.
10. `ip_mask` format (dotted or prefix; both handled) and whether `ipv6`
    carries a prefix length.
11. `protocol_mode` semantics (0 UDP, 1 TCP, 2 both is the daemon's reading).
    Does TCP use the same `vpn_port`?
12. Does the node TLS certificate chain to the tenant CA (FL_TLS_NODE
    verifies the peer but not the host name)? `insecure_nodes` is the
    opt-in escape hatch.
13. Does the gateway answer 0x81 detect pings, and does it require any
    of the vendor's extras (MTU probing, detect pings) before forwarding?
14. Do servers drop peers that miss type-100 reports? What is `sign_token`
    for?
15. The default MTU and the `advmss` arithmetic.
