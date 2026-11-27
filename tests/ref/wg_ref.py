#!/usr/bin/env python3
"""Independent reference for the WireGuard / CorpLink Noise known-answer tests.

Written from the public WireGuard protocol description and SPEC_VPN.md §1.2
only. X25519 (RFC 7748), ChaCha20 + Poly1305 (RFC 8439) and HChaCha20 are
implemented here in pure Python; BLAKE2s comes from hashlib. Before any
vector is produced, each pure-Python primitive is cross-checked against the
`openssl` CLI (pkeyutl -derive, enc -chacha20, mac Poly1305), so the
vectors do not rest on this file alone. Shares no code with the C side.

  wg_ref.py --print              print every vector
  wg_ref.py --check-c <fl_tests> run `fl_tests wg-vectors`, compare line by line
"""
import hashlib, hmac, os, struct, subprocess, sys, tempfile

# ---------------------------------------------------------------- X25519 (RFC 7748)
P = 2**255 - 19
A24 = 121665


def clamp(k: bytes) -> bytes:
    b = bytearray(k)
    b[0] &= 248
    b[31] = (b[31] & 127) | 64
    return bytes(b)


def x25519(k: bytes, u: bytes) -> bytes:
    k = int.from_bytes(clamp(k), "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def x25519_pub(k: bytes) -> bytes:
    return x25519(k, (9).to_bytes(32, "little"))


# ---------------------------------------------------------------- ChaCha20 / Poly1305 (RFC 8439)
def _rotl(v, c):
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 7)


def _rounds(state):
    s = list(state)
    for _ in range(10):
        _qr(s, 0, 4, 8, 12); _qr(s, 1, 5, 9, 13); _qr(s, 2, 6, 10, 14); _qr(s, 3, 7, 11, 15)
        _qr(s, 0, 5, 10, 15); _qr(s, 1, 6, 11, 12); _qr(s, 2, 7, 8, 13); _qr(s, 3, 4, 9, 14)
    return s


SIGMA = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]


def chacha20_block(key, counter, nonce12):
    st = SIGMA + list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce12))
    out = _rounds(st)
    return struct.pack("<16I", *[(out[i] + st[i]) & 0xFFFFFFFF for i in range(16)])


def chacha20_xor(key, counter, nonce12, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha20_block(key, counter + i // 64, nonce12)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)


def hchacha20(key, nonce16):
    st = SIGMA + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    s = _rounds(st)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p, acc = (1 << 130) - 5, 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i:i + 16] + b"\x01", "little")
        acc = (acc + n) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(b):
    return b"\0" * (-len(b) % 16)


def aead_seal(key, nonce12, pt, ad):
    otk = chacha20_block(key, 0, nonce12)[:32]
    ct = chacha20_xor(key, 1, nonce12, pt)
    mac = poly1305(otk, ad + _pad16(ad) + ct + _pad16(ct) + struct.pack("<QQ", len(ad), len(ct)))
    return ct + mac


def wg_nonce(counter):
    return b"\0" * 4 + struct.pack("<Q", counter)


def xaead_seal(key, nonce24, pt, ad):
    return aead_seal(hchacha20(key, nonce24[:16]), b"\0" * 4 + nonce24[16:], pt, ad)


# ---------------------------------------------------------------- BLAKE2s / Noise
def H(*parts):
    h = hashlib.blake2s()
    for p in parts:
        h.update(p)
    return h.digest()


def HMAC(key, data):
    return hmac.new(key, data, hashlib.blake2s).digest()


def MAC(key, data):
    return hashlib.blake2s(data, digest_size=16, key=key).digest()


def KDF(c, x, n):
    t0 = HMAC(c, x)
    out, prev = [], b""
    for i in range(1, n + 1):
        prev = HMAC(t0, prev + bytes([i]))
        out.append(prev)
    return out


CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
ID_CORPLINK = b"CorpLink v1 vpn@feilian" + b"-" * 11
ID_STOCK = b"WireGuard v1 zx2c4 Jason@zx2c4.com"


def tai64n(sec, nsec):
    return struct.pack(">QI", 0x400000000000000A + sec, nsec)


def handshake_vectors(tag, ident, psk, out):
    si = clamp(hashlib.sha256(b"fl-initiator-static").digest())
    sr = clamp(hashlib.sha256(b"fl-responder-static").digest())
    ei = clamp(hashlib.sha256(b"fl-initiator-ephemeral").digest())
    er = clamp(hashlib.sha256(b"fl-responder-ephemeral").digest())
    Si, Sr, Ei, Er = x25519_pub(si), x25519_pub(sr), x25519_pub(ei), x25519_pub(er)
    idx_i, idx_r = 0x11223344, 0x55667788
    ts = tai64n(1700000000, 123456789)

    C = H(CONSTRUCTION)
    Hh = H(C, ident)
    Hh = H(Hh, Sr)
    # initiation
    C = KDF(C, Ei, 1)[0]
    Hh = H(Hh, Ei)
    C, k = KDF(C, x25519(ei, Sr), 2)
    enc_static = aead_seal(k, wg_nonce(0), Si, Hh)
    Hh = H(Hh, enc_static)
    C, k = KDF(C, x25519(si, Sr), 2)
    enc_ts = aead_seal(k, wg_nonce(0), ts, Hh)
    Hh = H(Hh, enc_ts)
    msg = struct.pack("<I", 1) + struct.pack("<I", idx_i) + Ei + enc_static + enc_ts
    mac1 = MAC(H(b"mac1----", Sr), msg)
    init = msg + mac1 + b"\0" * 16
    # response
    C = KDF(C, Er, 1)[0]
    Hh = H(Hh, Er)
    C = KDF(C, x25519(er, Ei), 1)[0]
    C = KDF(C, x25519(er, Si), 1)[0]
    C, t, k = KDF(C, psk, 3)
    Hh = H(Hh, t)
    enc_empty = aead_seal(k, wg_nonce(0), b"", Hh)
    rmsg = struct.pack("<I", 2) + struct.pack("<I", idx_r) + struct.pack("<I", idx_i) + Er + enc_empty
    rmac1 = MAC(H(b"mac1----", Si), rmsg)
    resp = rmsg + rmac1 + b"\0" * 16
    t_send_i, t_recv_i = KDF(C, b"", 2)
    # data: a minimal 20-byte IPv4 header, padded to 32
    pkt = bytes.fromhex("4500001400004000400100000a0000020a000001")
    padded = pkt + b"\0" * (-len(pkt) % 16)
    data0 = struct.pack("<I", 4) + struct.pack("<I", idx_r) + struct.pack("<Q", 0) + \
        aead_seal(t_send_i, wg_nonce(0), padded, b"")
    keep1 = struct.pack("<I", 4) + struct.pack("<I", idx_r) + struct.pack("<Q", 1) + \
        aead_seal(t_send_i, wg_nonce(1), b"", b"")
    out[tag + "_init"] = init.hex()
    out[tag + "_resp"] = resp.hex()
    out[tag + "_send_i"] = t_send_i.hex()
    out[tag + "_recv_i"] = t_recv_i.hex()
    out[tag + "_data0"] = data0.hex()
    out[tag + "_keep1"] = keep1.hex()
    if tag == "v2":
        cookie = bytes([0x42]) * 16
        nonce = bytes(range(24))
        enc = xaead_seal(H(b"cookie--", Sr), nonce, cookie, mac1)
        out[tag + "_cookie_reply"] = (struct.pack("<I", 3) + struct.pack("<I", idx_i) + nonce + enc).hex()
        mac2 = MAC(cookie, init[:132])
        out[tag + "_init_mac2"] = (init[:132] + mac2).hex()


def vectors():
    out = {}
    out["x25519_pub_initiator"] = x25519_pub(clamp(hashlib.sha256(b"fl-initiator-static").digest())).hex()
    out["hchacha20"] = hchacha20(bytes(range(32)), bytes.fromhex("000000090000004a0000000031415927")).hex()
    out["xaead"] = xaead_seal(bytes(range(32)), bytes(range(100, 124)), b"corplink-c xchacha test",
                              b"ad").hex()
    handshake_vectors("v2", ID_CORPLINK, b"\0" * 32, out)
    handshake_vectors("stock_psk", ID_STOCK, bytes([0xA5]) * 32, out)
    return out


# ---------------------------------------------------------------- cross-check vs openssl CLI
def openssl(*args, data=b""):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


def self_check():
    a = clamp(hashlib.sha256(b"self-check-a").digest())
    b = clamp(hashlib.sha256(b"self-check-b").digest())
    with tempfile.TemporaryDirectory() as d:
        def pem(priv, name):
            der = bytes.fromhex("302e020100300506032b656e04220420") + priv
            p = os.path.join(d, name + ".der")
            open(p, "wb").write(der)
            return p
        pa, pb = pem(a, "a"), pem(b, "b")
        pubb = os.path.join(d, "b.pub")
        openssl("pkey", "-inform", "DER", "-in", pb, "-pubout", "-out", pubb)
        ss = openssl("pkeyutl", "-derive", "-keyform", "DER", "-inkey", pa, "-peerkey", pubb)
        assert ss == x25519(a, x25519_pub(b)), "x25519 disagrees with openssl"
        raw_pub = openssl("pkey", "-in", pubb, "-pubin", "-outform", "DER")[-32:]
        assert raw_pub == x25519_pub(b), "x25519 public key disagrees with openssl"
    key, nonce = bytes(range(32)), bytes(range(12))
    data = bytes(range(200))
    iv = struct.pack("<I", 1) + nonce
    ref = openssl("enc", "-chacha20", "-K", key.hex(), "-iv", iv.hex(), data=data)
    assert ref == chacha20_xor(key, 1, nonce, data), "chacha20 disagrees with openssl"
    pk = bytes(range(1, 33))
    with tempfile.NamedTemporaryFile() as f:
        f.write(data); f.flush()
        tag = openssl("mac", "-macopt", "hexkey:" + pk.hex(), "-in", f.name, "Poly1305").decode().strip()
    assert bytes.fromhex(tag) == poly1305(pk, data), "poly1305 disagrees with openssl"
    # HChaCha20 vs the ChaCha20 block: block = rounds(state) + state
    blk = chacha20_block(key, 7, nonce)
    st = SIGMA + list(struct.unpack("<8I", key)) + [7] + list(struct.unpack("<3I", nonce))
    s = struct.unpack("<16I", blk)
    hc = struct.pack("<8I", *[(s[i] - st[i]) & 0xFFFFFFFF for i in (0, 1, 2, 3, 12, 13, 14, 15)])
    assert hc == hchacha20(key, struct.pack("<I", 7) + nonce), "hchacha20 inconsistent"


def main():
    self_check()
    v = vectors()
    if len(sys.argv) >= 2 and sys.argv[1] == "--print":
        for k, val in v.items():
            print(f"{k}={val}")
        return 0
    if len(sys.argv) >= 3 and sys.argv[1] == "--check-c":
        got = subprocess.run([sys.argv[2], "wg-vectors"], capture_output=True, text=True, check=True).stdout
        c = dict(line.split("=", 1) for line in got.split() if "=" in line)
        bad = 0
        for k, val in v.items():
            if c.get(k) != val:
                bad += 1
                print(f"MISMATCH {k}\n  ref {val}\n  C   {c.get(k)}")
        print(f"{len(v) - bad}/{len(v)} WireGuard vectors match")
        return 1 if bad else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
