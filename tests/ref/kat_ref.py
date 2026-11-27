#!/usr/bin/env python3
"""Independent reference for the corplink-c known-answer tests.

Written from the behavioural spec only (SPEC_CLIENT_API.md §5, SPEC_VPN.md §2.4),
using nothing but the Python standard library and the `openssl` CLI, so it
shares no code with the C implementation it checks.

  kat_ref.py --print                 print every vector
  kat_ref.py --check-c  <fl_tests>   run `fl_tests vectors`, compare line by line
  kat_ref.py --check-real <fl_tests> real-secret KAT: needs CORPLINK_SIGN_SECRET,
                                     else exits 77 (ctest: skipped)
"""
import base64, hashlib, hmac, os, subprocess, sys

DEVICE_ID = "0123456789abcdef0123456789abcdef"
COMPANY = " ACME-Corp "
TEST_SECRET = b"feilian-c-test-secret"

LIST_IN = dict(method="GET", path="/api/vpn/list",
               query="app_version=3.2.16&os=Windows&timestamp=1700000000", body=b"",
               cookie="csrf-token=tok123; device_id=" + DEVICE_ID, device_token="",
               csrf="tok123", knock="", jwt="")
CONN_IN = dict(method="POST", path="/vpn/conn", query="os=Windows&timestamp=1700000000",
               body=b'{"public_key":"AAAA","mode":"Split"}', cookie="vpn-token=jwtABC",
               device_token="", csrf="tok123", knock="", jwt="jwtABC")


def openssl_aes_hex(plain: bytes) -> str:
    key = hashlib.md5(b"9007199254740991").hexdigest().encode()     # 32 ASCII bytes
    iv = hashlib.sha1(key).hexdigest()[:16].encode()                  # 16 ASCII bytes
    out = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex()],
                         input=plain, capture_output=True, check=True).stdout
    return out.hex()


def hkdf(ikm: bytes, salt: bytes, info: bytes, n: int) -> bytes:
    prk = hmac.new(salt or b"\0" * 32, ikm, hashlib.sha256).digest()
    t, okm, i = b"", b"", 1
    while len(okm) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:n]


def canonical(mask: int, d: dict) -> bytes:
    items = {1: d["method"].encode(), 2: d["path"].encode(), 3: d["query"].encode(),
             4: hashlib.sha256(d["body"]).digest() if d["body"] else b"",
             5: d["cookie"].encode(), 6: d["device_token"].encode(), 7: d["csrf"].encode(),
             8: d["knock"].encode(), 9: d["jwt"].encode()}
    return b"".join(items[b] for b in range(1, 10) if mask & (1 << b))


def varint(v: int) -> bytes:
    out = b""
    while True:
        c = v & 0x7F
        v >>= 7
        out += bytes([c | (0x80 if v else 0)])
        if not v:
            return out


def sign(secret: bytes, mask: int, d: dict) -> str:
    key = hkdf(secret, b"", (COMPANY.strip().lower() + "|" + DEVICE_ID).encode(), 32)
    mac = hmac.new(key, canonical(mask, d), hashlib.sha256).digest()
    pb = b"\x08" + varint(1) + b"\x18" + varint(mask) + b"\x22" + varint(32) + mac
    return "v1;" + base64.b64encode(pb).decode()


def vectors() -> dict:
    v = {}
    for name, pw in (("pw_P@ssw0rd!", b"P@ssw0rd!"), ("pw_empty", b""),
                     ("pw_16bytes", b"hello world 1234"), ("pw_Abc123456", b"Abc123456")):
        v[name] = openssl_aes_hex(pw)
    v["hkdf_rfc5869_case1"] = hkdf(bytes([0x0B] * 22), bytes(range(13)), bytes(range(0xF0, 0xFA)), 42).hex()
    v["canon_510_hex"] = canonical(510, LIST_IN).hex()
    v["canon_542_hex"] = canonical(542, CONN_IN).hex()
    v["sign_test_510"] = sign(TEST_SECRET, 510, LIST_IN)
    v["sign_test_542"] = sign(TEST_SECRET, 542, CONN_IN)
    return v


def run_c(binary: str, mode: str) -> dict:
    out = subprocess.run([binary, mode], capture_output=True, text=True, check=True).stdout
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def compare(expected: dict, got: dict) -> int:
    bad = 0
    for k, v in expected.items():
        ok = got.get(k) == v
        bad += not ok
        print(("ok   " if ok else "FAIL ") + k + ("" if ok else f"\n  ref {v}\n  c   {got.get(k)}"))
    return 1 if bad else 0


def main() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] == "--print":
        for k, v in vectors().items():
            print(f"{k}={v}")
        return 0
    if len(sys.argv) >= 3 and sys.argv[1] == "--check-c":
        return compare(vectors(), run_c(sys.argv[2], "vectors"))
    if len(sys.argv) >= 3 and sys.argv[1] == "--check-real":
        raw = os.environ.get("CORPLINK_SIGN_SECRET", "")
        if not raw:
            print("CORPLINK_SIGN_SECRET not set: real-secret KAT skipped")
            return 77
        if raw.startswith("base64:"):
            secret = base64.b64decode(raw[7:])
        elif raw.startswith("hex:"):
            secret = bytes.fromhex(raw[4:])
        else:
            secret = raw.encode()
        exp = {"sign_real_510": sign(secret, 510, LIST_IN), "sign_real_542": sign(secret, 542, CONN_IN)}
        return compare(exp, run_c(sys.argv[2], "sign-real"))
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
