# corplink-c

A clean-room client for FeiLian / CorpLink (Volcengine) written in C, with a
[CUI](https://github.com/yappologistic/CUI) window front-end.

It was built only from behavioural specifications of the official Linux
client v3.2.16 (`SPEC_CLIENT_API.md`, `SPEC_VPN.md`). It contains no
proprietary code. Phase F1 covers company activation, sign-in, the gateway
list and sign-out. Phase F2 adds the VPN tunnel: a user-space WireGuard
implementation with the CorpLink Noise identifier, UDP and WG-over-TCP
transports, the `utun` TUN device, routes, and a local DNS proxy. Phase F3
adds a selectable reported OS (Windows / macOS / Android), the real app's
screen order (company code -> e-mail + password -> MFA -> VPN home) with the
login wire details of the user's reference client, a rootless **proxy mode**
(local SOCKS5/HTTP over a user-space TCP/IP stack), and **chaining** through
an upstream SOCKS5/HTTP proxy (e.g. v2ray -> FeiLian -> target).

## Status

| Area | State |
|---|---|
| Company activation (`/api/match`, `isealsuite.com` first, then `volcengine.cn`; `code/unit` input) | done |
| Request decoration (base query params, User-Agent, cookie jar, `csrf-token`, server-time offset from `Date`) | done |
| Request signing (`Sign: v1;…`, HKDF + HMAC-SHA256, rules from `signing_config` or the local defaults 510/542) | done; needs the root secret, see below |
| Tenant TLS: custom CA from `self_signed_cert`, key pin from `public_key` (PEM key/cert or `sha256//`) | done; the pin format is unverified |
| Login state machine on `next.action`: password (AES), LDAP, RADIUS + challenge, TOTP, SMS/e-mail code, 2FA (`mobile`, `email`, `otp`, `password`), SelectUser, ChangeInitPassword / ForgetPassword (+ skip), OpenWebview, GoToLink | done |
| QR-code login, third-party SSO with PKCE | implemented (polling flows, window + TUI, graphical QR code rendered by the built-in encoder `fl_qr`); response schemas unverified against a live tenant |
| EULA check/sign after login | implemented, tolerant parsing, never blocks login; schemas unverified against a live tenant |
| Gateway list (`/api/vpn/list`) | done |
| Logout (`/api/logout?logout_all=false&code=…`) | done |
| CUI window: company code, adaptive login, MFA/OTP, gateway table, background worker | done |
| Optional ANSI/termios terminal UI (`-DFL_BUILD_TUI=ON`) | done |
| **F2** `/vpn/ping`, `/vpn/conn` (fresh X25519 key per connect, 1010 = retry with a new key, 3002 = OTP prompt), signed with mask 542 | done, unit-tested against the mock |
| **F2** WireGuard Noise_IKpsk2 (CorpLink `v2` identifier or stock), PSK, MAC1/MAC2 + cookie replies, transport keys, replay window, rekey/keepalive timers (persistent keepalive 25 s) | done, known-answer + two-endpoint tests |
| **F2** Transports: UDP, WG-over-TCP (LE u32 framing), AUTO (UDP, switch on handshake/session timeout) | done, tested over socketpairs |
| **F2** TUN `utun` (TUNSETIFF) + `ip` shell-outs: MTU, address, split/full routes, gateway-protected routes, rollback on failure | commands unit-tested (recorded); real TUN only compile-tested |
| **F2** DNS proxy on 127.0.0.1:53, UDP + TCP (split domains -> `vpn_dns`, dynamic-domain route learning from answers), `/etc/resolv.conf` rewrite + restore (incl. symlinks) | tested on unprivileged ports / temp files |
| **F2** `/vpn/report` type 100 every 60 s, type 101 on disconnect | done, tested |
| **F2** CUI Connect/Disconnect + live status panel; TUI connect/status/disconnect | done; window path tested headless |
| **F3** Selectable reported OS: Windows (default) / macOS / Android, each a coherent profile (UA, os, os_version, os_release, brand, model, soc, build number, device-name style, query-parameter set); config `spoof.os` + selector on the company-code and login screens; `--os` in the TUI | done; leak test runs for every profile |
| **F3** Login flow: company code -> e-mail + password (default `account_type` `email`) -> MFA if demanded -> VPN home; wire details from the reference client (no query on 3.2.16 login calls, double envelope, `main` = signed in, `admin-csrf-token`, Origin/Referer, VPN OTP pre-verify, `/vpn/conn` body with `sign_token`) | done, mock-transport tests |
| **F3** Proxy mode: local SOCKS5 (CONNECT + UDP ASSOCIATE) + HTTP (CONNECT and plain forward) on a configurable port, user-space IPv4/IPv6 TCP/UDP stack, tunnel DNS for split domains, Split = VPN routes through the tunnel + the rest direct; no root | done; end-to-end test through an in-test WireGuard gateway |
| **F3** Upstream proxy (`upstream_proxy`, socks5/http, optional auth) for tenant/node HTTPS and the WG-over-TCP transport; UDP/AUTO forced to TCP | done; dialers tested against mock SOCKS5/HTTP proxies |
| **F3** Proxy mode: IPv6 through the tunnel, SOCKS5 UDP ASSOCIATE relay, IP fragment reassembly + outbound fragmentation, TCP SACK/window scaling/Reno congestion control | done, end-to-end tests through the in-test gateway |
| Vendor extras: 0x81 detect ping (sent on connect + each report, RTT/loss stats, ranking helper), MTU probing helpers, server-pushed route/DNS/MTU changes from report replies, dynamic-domain route learning from DNS answers, DNS over TCP | done; central DNS bloom filters, SPA knock and auto-disconnect policies not implemented (wire format/policy unknown, needs live tenant/spec) |
| CI (`.github/workflows/ci.yml`: GUI+TUI build, ctest) | written; may need to be added by hand if the GitHub App lacks workflow-file permission |
| License | Apache-2.0 (`LICENSE`, `NOTICE`); cJSON remains MIT |

## Reported OS: selectable, and no real system information is sent

The client reports a SPOOFED platform. Pick it before signing in (selector
on the company-code and login screens, `--os` in the TUI, or config
`"spoof": {"os": "windows" | "macos" | "android"}`; default Windows). Each
choice is one internally consistent profile (`src/core/fl_config.c`,
documented in `src/core/fl_spoof.h`):

| | Windows (default) | macOS | Android |
|---|---|---|---|
| User-Agent | `CorpLink/3.2.16 (windows; Windows 10.0.19045; en)` | `CorpLink/3.2.16 (macos; macOS 14.6.1; en)` | `CorpLink/201000 (GooglePixel; Android 10; en)` |
| `os` / `os_version` | `Windows` / `10.0.19045` | `Mac` / `14.6.1` | `Android` / `10` |
| `os_release` | `Windows 10 Pro` | `macOS 14.6.1` | (not sent) |
| `brand` / `model` | `LENOVO` / `ThinkPad T14 Gen 2` | `Apple` / `MacBookPro18,3` | `Google` / `Pixel 4` |
| `soc` | `x86_64` | `arm64` | (not sent) |
| `build_number` | `8362` | `8362` | `2008` |
| query set | daemon set (`app_version brand build_number client_source language model os os_release os_version soc timestamp`) | same | Android set (`… os os_version os_version_patch timestamp`, no `os_release`/`soc`) |
| `device_name` | random `DESKTOP-XXXXXXX` | random `MacBook-Pro-XXXX` | `Pixel 4` |

`device_id` is 32 random hex characters, generated once. Switching the
profile regenerates a generated `device_name` so it matches the platform and
keeps `device_id`. Every field except `os` (the selector) can still be
overridden in `spoof` (`app_version`, `build_number`, `client_source`,
`os_version`, `os_release`, `os_version_patch`, `brand`, `model`, `soc`,
`language`, `ua_platform`, `ua_os_name`, `ua_app_version`):

```json
"spoof": { "os": "windows", "os_version": "10.0.22631", "model": "Surface Laptop 5" }
```

Provenance: the Android UA and query set come from the user's reference
client (github.com/zeroexlive/Vpn, which uses the corplink-go UA and was
accepted by the user's tenant); `os=Mac` is that client's macOS value. The
Windows and macOS values are plausible defaults, not observed values; adjust
them if a tenant rejects them.

The client never reads anything about the real machine: no `uname`, no
`gethostname`, no `/etc/os-release`, no machine-id, no DMI/MAC/`ifaddrs`,
no user name, and the real interface MAC (`smac`) is never sent, for any
profile. (The reference client sends `/etc/machine-id` and the host name as
device cookies; this client deliberately does not.) Two tests enforce it:

- `no_sysinfo` scans `src/` for those calls.
- `spoof` runs login, MFA send, gateway list and logout against the mock
  transport **once per profile**. It checks the profile's UA and `os` /
  `os_version` on every decorated request, the query set per platform, that
  the other platforms' names never appear, and that the real kernel release,
  host name, "linux", "aarch64" and distro names appear nowhere in any URL,
  header or body.

## Login flow (F3) and the user's reference client

Screen order, as in the real app: **company code** (with the reported-OS
selector) -> **e-mail + password** (the tenant's other methods - LDAP,
RADIUS, authenticator code, SMS/e-mail code - stay available as tabs) ->
**MFA** only when the server answers `next.action = 2FA` (plus the other
server-driven steps) -> **VPN home** (gateway list, VPN/Proxy mode, Connect).

Where the user's reference implementation (github.com/zeroexlive/Vpn,
tested against a live tenant) and our reverse-engineered spec differed,
the reference client wins for the login wire details. Each change is marked
in the code:

| Detail | F1/F2 (spec) | F3 (reference client) |
|---|---|---|
| Query on `/api/login/setting`, `/api/v1/login*` | full daemon base set | none |
| Query on `/api/v1/login/mfa/send|verify`, `/api/mfa/type` | full base set | `os`, `os_version` only |
| Query on `/api/match` | base set + `language` | `language=en` only |
| Default `account_type` | `userid` | `email` |
| `data` as a JSON *string* (double envelope) | not handled | parsed |
| `next.action = "main"` | back to the method chooser | signed in (main layout) |
| Headers | `csrf-token` | + `admin-csrf-token`, `Origin` / `Referer` = tenant origin, `Accept-Language: en-US` |
| VPN OTP | only inside `/vpn/conn` after a 3002 | `POST /api/mfa/code/verify {mfa_scene:"vpn",code,code_type:"otp"}` first, then also in `/vpn/conn` |
| `/vpn/conn` body | `mode, not_auto, export_id, public_key, otp?` | `mode, public_key, otp?, export_id, sign_token, not_auto` (`sign_token` = previous reply's, `""` first) |
| Android query on node requests | n/a | used by the Android profile |
| Device cookies | random id + random name | same (the reference client's machine-id/hostname are NOT copied) |

Not taken from the reference client: its experimental "portal refresh"
calls and the TOTP-secret storage (the user can still type the OTP).

## Proxy mode (F3): no root needed

`vpn_mode: "proxy"` (or "Proxy mode" in the window, `--mode proxy` in the
TUI) exposes the tunnel as a local proxy instead of a TUN device:

- One port (`proxy_port`, default 1080; `proxy_listen`, default 127.0.0.1)
  speaks **SOCKS5** (no auth, CONNECT and UDP ASSOCIATE; IPv4, IPv6 and
  domain targets) and **HTTP** (`CONNECT host:port`, plus plain
  `GET http://…` forwarding with `Connection: close`).
- No TUN, no routes, no resolv.conf, no privileges. The WireGuard device
  writes its packets into a socketpair; a small user-space IPv4/IPv6 TCP/UDP
  stack (`fl_netstack`) on the other end owns the tunnel addresses from
  `/vpn/conn`.
- Routing: Full mode sends everything through the tunnel. Split mode sends
  destinations inside the gateway's routes (and the VPN DNS servers) through
  the tunnel and opens everything else directly from this host
  (`proxy_direct: false` sends everything through the tunnel instead).
- Names: split-domain names (or all names in Full mode / when the gateway
  sent no split list) are resolved with the VPN DNS **through the tunnel**;
  others with the system resolver.

Use it with e.g. `curl --socks5-hostname 127.0.0.1:1080 http://intranet/`,
`curl -x http://127.0.0.1:1080 …`, a browser's SOCKS setting, or
`ALL_PROXY=socks5h://127.0.0.1:1080`.

The stack does IPv6 through the tunnel (when `/vpn/conn` hands out an IPv6
address), SOCKS5 UDP relaying with the same tunnel/direct routing as CONNECT,
bounded IP fragment reassembly and outbound fragmentation, and TCP with
SACK, window scaling (256 KiB receive buffer) and Reno-style congestion
control. Remaining limits: SOCKS UDP `FRAG != 0` datagrams are dropped,
tunnel DNS is IPv4 A-record based (no AAAA), no TCP timestamps, no ICMP.
The listener has no authentication: keep it on 127.0.0.1.

## Chaining through an upstream proxy (F3)

`upstream_proxy` makes FeiLian's own outbound connections go through another
proxy, e.g. **v2ray/xray -> FeiLian -> target**:

```json
"upstream_proxy": "socks5://127.0.0.1:10808"
```

or `"http://user:pass@127.0.0.1:10809"`, or the object form
`{"scheme":"socks5","host":"127.0.0.1","port":10808,"username":"u","password":"p"}`
(also the "Upstream proxy" field on the gateway screen, `--upstream` in the
TUI; `none` clears it).

- Tenant, discovery and gateway-node HTTPS use it (libcurl; `socks5h`, so
  names are resolved by the upstream proxy; TLS and certificate pinning stay
  end to end).
- The WireGuard **TCP** transport dials the gateway's `vpn_port` through it
  (SOCKS5 CONNECT or HTTP CONNECT).
- **UDP cannot be chained**: v2ray/xray SOCKS inbounds usually lack UDP
  ASSOCIATE for this use and HTTP proxies have no UDP, so with an upstream
  proxy set the tunnel always uses WG-over-TCP (UDP and Auto are replaced,
  the status shows "UDP replaced by TCP"). Whether a node configured for UDP
  also accepts TCP on its `vpn_port` is a live-gateway question.

Typical chain setups:

1. v2ray client with a local SOCKS inbound on 10808, FeiLian in **proxy
   mode** on 1080 with `upstream_proxy` = `socks5://127.0.0.1:10808`. Apps
   use 127.0.0.1:1080; FeiLian's traffic to the tenant and gateway leaves
   through v2ray. No root anywhere.
2. Same, FeiLian in **TUN mode**: use Split mode, or exclude v2ray's own
   server address from the tunnel, otherwise a Full tunnel would route
   v2ray's outbound connection into FeiLian and loop.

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

### On a normal machine

Install the dev packages, then configure **without** any toolchain file;
`find_library` / `find_path` locate the system libraries and headers.

On Debian/Ubuntu:

```sh
sudo apt update
sudo apt install -y cmake ninja-build build-essential pkg-config \
    libcurl4-openssl-dev libssl-dev libx11-dev

cmake -S . -B build -G Ninja -DFL_BUILD_TUI=ON
ninja -C build
ctest --test-dir build --output-on-failure
```

On a headless box with no X11, skip the window front-end:

```sh
cmake -S . -B build -G Ninja -DFL_BUILD_GUI=OFF -DFL_BUILD_TUI=ON
```

### In the Hark workspace (zig cc)

This sandbox has no dev symlinks, so libraries are linked by full path, and
the cross toolchain file targets `aarch64-linux-gnu.2.28`. The Xlib headers
come from the Debian trixie packages `libx11-dev 2:1.8.12-1` and
`x11proto-dev 2024.1-1`, unpacked with `dpkg -x` into `/workspace/tools/x11`
(CMake looks there by default); the library is the system `libX11.so.6`.

```sh
export PATH=/workspace/tools/cmake-venv/bin:$PATH
cmake -S . -B build -G Ninja \
      -DCMAKE_TOOLCHAIN_FILE=cmake/zig-aarch64-linux.cmake \
      -DFL_BUILD_TUI=ON
ninja -C build
ctest --test-dir build --output-on-failure
```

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
corplink-tui [--config <path>] [--os windows|macos|android] [--mode tun|proxy]
             [--proxy-port N] [--proxy-listen IP] [--upstream URL|none]   # terminal (optional build)
```

Options given to the TUI are saved to the config. The window has the same
controls (OS selector on the company/login screens; VPN/Proxy mode, proxy
port and upstream proxy on the gateway screen; saved when you press Connect).

Each mode:

- **VPN mode (TUN)**: run as root (`sudo corplink-cui` / `sudo corplink-tui
  --mode tun`), pick a gateway, Split/Full, Connect. System routes and DNS
  point at the tunnel.
- **Proxy mode**: run as a normal user (`corplink-tui --mode proxy
  --proxy-port 1080`), Connect, then point apps at `127.0.0.1:1080` (SOCKS5
  or HTTP).
- **Chained**: add `--upstream socks5://127.0.0.1:10808` (v2ray's local
  SOCKS) to either mode.

The config lives at `$XDG_CONFIG_HOME/corplink-c/config.json` (default
`~/.config/corplink-c/config.json`). Its directory is created 0700 and the
file is written 0600, atomically. It holds the tenant, the device identity,
the `spoof` overrides, the signing rules, the optional `sign_secret` and the
session cookies. Passwords are never stored. They are wiped from memory after
each request.

The login session is saved in that config: after sign-in the session cookies
and the signed-in flag are persisted, and the next launch checks the saved
session (`/api/info/ping`) and goes straight to the gateway list when it is
still valid — no password needed. A transient failure of that check (network
down, 5xx) keeps the saved session; only a definitive rejection (code 101,
401/403, or a redirect) clears it. **Sign out** clears the saved session.
Note that `sudo` usually changes `HOME`, so a session saved as your normal
user is not visible to a root run (and vice versa): run consistently as one
user, or pass the same `--config <path>` to both.

Flow: choose the OS to report and enter the company code (`acme` or
`acme/<unit>`). Then sign in with e-mail and password (or another method the
tenant offers). The screens follow the server's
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
- `ui_headless` also connects and disconnects through the window's worker,
  and renders the proxy-mode controls and the OS selector.
- `f3login` (F3): the e-mail flow against the mock: `/api/match?language=en`,
  login calls without query, double-envelope 2FA reply, MFA calls with only
  `os`/`os_version`, `main` = signed in, `admin-csrf-token` + Origin/Referer,
  the VPN OTP pre-verify, LDAP still available, the upstream proxy handed to
  the transport (and a malformed one refusing to send directly), config round
  trip of the F3 keys.
- `upstream` (F3): URL parsing; SOCKS5 CONNECT against a mock SOCKS5 proxy
  (domain + IPv4, no-auth and RFC 1929 user/pass, wrong password, refused
  CONNECT, proxy down); HTTP CONNECT with Basic auth against a mock HTTP
  proxy (and a 407); the WG-over-TCP transport through the SOCKS5 proxy with
  framing intact and the host name resolved by the proxy.
- `netstack` (F3): checksums, CIDR matching, DNS query/answer helpers, the
  routing decision, and TCP against an in-test server: handshake, data queued
  before the handshake, echo, retransmission after a lost segment, a 20 KB
  segmented transfer, FIN/TIME_WAIT, refused, RST for unknown segments, bad
  checksums, SYN give-up.
- `proxymode` (F3): `fl_vpn_connect` in proxy mode through an in-test
  WireGuard gateway that runs a fake TCP server and DNS: SOCKS5 to an IP and
  to a split-domain name (tunnel DNS), HTTP CONNECT, plain HTTP forwarding,
  a direct connection outside the routes, UDP ASSOCIATE relay (tunnel +
  direct, stranger rejection), IPv6 CONNECT/UDP through the tunnel; no `ip`
  command is ever run and no privilege check applies; VPN OTP pre-verify and
  `sign_token`; then a second connect with `upstream_proxy` set that must ask
  for the TCP transport.

What is **not** tested here: a real TUN device, real `ip` commands, binding
port 53, the real `/etc/resolv.conf`, real UDP/TCP sockets to a gateway, and
anything against a live CorpLink gateway. The sandbox has no root.

## Layout

```
src/core/      fl_spoof.h fl_util fl_crypto fl_http fl_http_curl fl_config fl_api fl_login
               fl_wg_crypto fl_wg_noise fl_wg_transport fl_wg_dev (WireGuard)
               fl_netcfg (TUN/routes) fl_dns (proxy, resolv.conf) fl_vpn_api fl_vpn (session)
               fl_upstream (SOCKS5/HTTP CONNECT dialer) fl_netstack (user-space TCP/IP)
               fl_proxy (local SOCKS5/HTTP proxy mode)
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
5. Base query parameters: F3 follows the reference client (none on the
   3.2.16 login calls, `os`/`os_version` on MFA calls, the full set elsewhere).
   Do VPN-list/logout/info endpoints need them, and does the gateway check the
   query set against the reported OS?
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

F3, also for a live tenant/gateway:

16. Does the tenant accept each reported OS (Windows / macOS / Android)
    with these values, and does it pick different login methods or
    policies per OS? `os=Mac` vs `macOS`/`darwin` is unconfirmed.
17. Does the double envelope (`data` as a string) appear on other endpoints
    than login, and is `/api/mfa/code/verify` always required before
    `/vpn/conn` when the gateway asks for an OTP?
18. Does a node configured for UDP accept WG-over-TCP on its `vpn_port`
    (needed whenever an upstream proxy is set)? Which TCP port otherwise?
19. Does the gateway check `sign_token` across reconnects?
20. Proxy-mode throughput and behaviour with the gateway's MTU (MSS is
    MTU - 40; no fragments are sent).
