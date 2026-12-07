#!/usr/bin/env python3
"""Independent, deliberately simple Python reference for HC640's encryption layers.

Written from docs/SPEC.md (v3 block cipher, XHC640-Poly1305), docs/SPEC-v4.md (HC640 v4,
HC640v4-Poly1305) and docs/FORMAT.md (cipher suites, glyph encoding, fingerprints), NOT from the Rust
code, then checked against tests/vectors/hc640/*.json. Agreement shows the specs are complete; any
disagreement is a spec gap worth reporting. Standard library only. Slow, not constant-time: for
checking, never for real use.

Run: python3 reference/python/hc640_ref.py
"""
import hashlib, hmac, json, os, sys

M64 = (1 << 64) - 1
M32 = (1 << 32) - 1

# ---------------------------------------------------------------- GF(2^8) / 0x11B
def gmul(a, b):
    p = 0
    while b:
        if b & 1:
            p ^= a
        a = ((a << 1) ^ 0x11B) if a & 0x80 else a << 1
        b >>= 1
    return p

def ginv(a):
    if a == 0:
        return 0
    r, e = 1, 254
    while e:
        if e & 1:
            r = gmul(r, a)
        a = gmul(a, a)
        e >>= 1
    return r

rotl8 = lambda b, k: ((b << k) | (b >> (8 - k))) & 0xFF
SBOX = [(lambda b: b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0xC5)(ginv(x)) for x in range(256)]

# ---------------------------------------------------------------- HC640 v3 block cipher (SPEC.md)
def F(x):
    x = [SBOX[b] for b in x]
    x = [x[(5 * i) % 16] for i in range(16)]
    y = [0] * 16
    for c in range(4):
        a = x[4 * c:4 * c + 4]
        for r in range(4):
            y[4 * c + r] = gmul(a[r], 2) ^ gmul(a[(r + 1) % 4], 3) ^ a[(r + 2) % 4] ^ a[(r + 3) % 4]
    return y

xor = lambda a, b: [p ^ q for p, q in zip(a, b)]

def v3_round_keys(key):
    a, b, rk = list(key[:16]), list(key[16:]), []
    for r in range(17):
        rc = list(((0x9E3779B97F4A7C15F39CC0605CEDC834 * (r + 1)) % (1 << 128)).to_bytes(16, "little"))
        t = xor(F(F(xor(a, rc))), b)
        b, a = a, t
        rk.append(a)
    return rk

def v3_encrypt(rk, block):
    x = list(block)
    for r in range(16):
        x = F(xor(x, rk[r]))
    return bytes(xor(x, rk[16]))

# ---------------------------------------------------------------- Poly1305 (RFC 8439)
def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p, acc = (1 << 130) - 5, 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i:i + 16] + b"\x01", "little")
        acc = (acc + n) * r % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")

pad16 = lambda b: b + b"\x00" * (-len(b) % 16)
def mac_data(aad, ct):
    return pad16(aad) + pad16(ct) + len(aad).to_bytes(8, "little") + len(ct).to_bytes(8, "little")

# ---------------------------------------------------------------- XHC640-Poly1305 (SPEC.md)
def xhc640_seal(key, nonce, aad, pt):
    outer = v3_round_keys(key)
    sk = v3_encrypt(outer, nonce[:15] + b"\x01") + v3_encrypt(outer, nonce[:15] + b"\x02")
    inner = v3_round_keys(sk)
    blk = lambda i: v3_encrypt(inner, nonce[15:] + i.to_bytes(7, "big"))
    otk = blk(0) + blk(1)
    ks = b"".join(blk(2 + i) for i in range((len(pt) + 15) // 16))
    ct = bytes(p ^ k for p, k in zip(pt, ks))
    return ct, poly1305(otk, mac_data(aad, ct))

# ---------------------------------------------------------------- ChaCha20 / XChaCha20-Poly1305
def _qr(s, a, b, c, d):
    rl = lambda x, k: ((x << k) | (x >> (32 - k))) & M32
    s[a] = (s[a] + s[b]) & M32; s[d] = rl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32; s[b] = rl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M32; s[d] = rl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32; s[b] = rl(s[b] ^ s[c], 7)

def _chacha_rounds(s):
    for _ in range(10):
        _qr(s, 0, 4, 8, 12); _qr(s, 1, 5, 9, 13); _qr(s, 2, 6, 10, 14); _qr(s, 3, 7, 11, 15)
        _qr(s, 0, 5, 10, 15); _qr(s, 1, 6, 11, 12); _qr(s, 2, 7, 8, 13); _qr(s, 3, 4, 9, 14)

CHACHA_C = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
w32 = lambda b: [int.from_bytes(b[i:i + 4], "little") for i in range(0, len(b), 4)]

def hchacha20(key, n16):
    s = CHACHA_C + w32(key) + w32(n16)
    _chacha_rounds(s)
    return b"".join(x.to_bytes(4, "little") for x in s[0:4] + s[12:16])

def chacha20_block(key, ctr, n12):
    s0 = CHACHA_C + w32(key) + [ctr] + w32(n12)
    s = list(s0)
    _chacha_rounds(s)
    return b"".join(((a + b) & M32).to_bytes(4, "little") for a, b in zip(s, s0))

def xchacha20poly1305_seal(key, nonce, aad, pt):
    sk = hchacha20(key, nonce[:16])
    n12 = b"\x00" * 4 + nonce[16:]
    otk = chacha20_block(sk, 0, n12)[:32]
    ks = b"".join(chacha20_block(sk, 1 + i, n12) for i in range((len(pt) + 63) // 64))
    ct = bytes(p ^ k for p, k in zip(pt, ks))
    return ct, poly1305(otk, mac_data(aad, ct))

# ---------------------------------------------------------------- HC640 v4 (SPEC-v4.md)
V4_C = [int.from_bytes(b"HC640 v4 ARX 1024-bit keystream\x00"[i:i + 8], "little") for i in range(0, 32, 8)]
V4_D = [0xCBBB9D5DC1059ED8, 0x629A292A367CD507, 0x9159015A3070DD17, 0x152FECD8F70E5939]

def _g(s, a, b, c, d):
    rr = lambda x, k: ((x >> k) | (x << (64 - k))) & M64
    s[a] = (s[a] + s[b]) & M64; s[d] = rr(s[d] ^ s[a], 32)
    s[c] = (s[c] + s[d]) & M64; s[b] = rr(s[b] ^ s[c], 24)
    s[a] = (s[a] + s[b]) & M64; s[d] = rr(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M64; s[b] = rr(s[b] ^ s[c], 63)

def v4_block(key, nonce, ctr):
    w64 = lambda b: [int.from_bytes(b[i:i + 8], "little") for i in range(0, len(b), 8)]
    s0 = V4_C + w64(key) + w64(nonce) + [ctr] + V4_D
    s = list(s0)
    for r in range(20):
        if r % 2 == 0:
            _g(s, 0, 4, 8, 12); _g(s, 1, 5, 9, 13); _g(s, 2, 6, 10, 14); _g(s, 3, 7, 11, 15)
        else:
            _g(s, 0, 5, 10, 15); _g(s, 1, 6, 11, 12); _g(s, 2, 7, 8, 13); _g(s, 3, 4, 9, 14)
    return b"".join(((a + b) & M64).to_bytes(8, "little") for a, b in zip(s, s0))

def hc640v4_seal(key, nonce, aad, pt):
    otk = v4_block(key, nonce, 0)[:32]
    ks = b"".join(v4_block(key, nonce, 1 + i) for i in range((len(pt) + 127) // 128))
    ct = bytes(p ^ k for p, k in zip(pt, ks))
    return ct, poly1305(otk, mac_data(aad, ct))

# ---------------------------------------------------------------- cipher suites (FORMAT.md §2)
def suite_seal(suite, master, nonce, aad, pt):
    k = lambda label: hmac.new(master, label, hashlib.sha256).digest()
    k_h, k_x, k_4 = k(b"HC640 v7 xhc640-poly1305"), k(b"HC640 v7 xchacha20-poly1305"), k(b"HC640 v7 hc640v4-poly1305")
    if suite == 5:
        c, t = xchacha20poly1305_seal(k(b"HC640 v7 xchacha20-poly1305 standalone"), nonce, aad, pt)
        return c + t
    if suite in (2, 4):
        c, t = xchacha20poly1305_seal(k_x, nonce, aad, pt)
        pt = c + t
    c, t = (xhc640_seal(k_h, nonce, aad, pt) if suite in (1, 2) else hc640v4_seal(k_4, nonce, aad, pt))
    return c + t

# ---------------------------------------------------------------- glyphs and fingerprints (FORMAT.md §3.5, §6)
def glyph_encode(data):
    p = (8 - (len(data) + 1) % 8) % 8
    buf = bytes([p]) + data + b"\x00" * p
    out = ""
    for i in range(0, len(buf), 8):
        n = int.from_bytes(buf[i:i + 8], "big")
        digits = []
        for _ in range(7):
            digits.append(n % 640)
            n //= 640
        out += "".join(chr(0x13000 + d) for d in reversed(digits))
    return out

def fingerprint_words(fp, words, n=8):
    v = int.from_bytes(fp[:16], "big")
    out = []
    for _ in range(n):
        out.append(words[v % 640])
        v //= 640
    return out

# ---------------------------------------------------------------- self-checks against the published vectors
def main():
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
    vec = lambda name: json.load(open(os.path.join(root, "tests", "vectors", "hc640", name + ".json")))
    h = bytes.fromhex
    ok = fail = 0
    def check(name, got, want):
        nonlocal ok, fail
        if got == want:
            ok += 1
        else:
            fail += 1
            print(f"MISMATCH {name}: got {got!r}, want {want!r}")
    # sanity: our ChaCha/Poly1305 against RFC 8439 vectors before trusting them
    check("RFC 8439 2.5.2 poly1305", poly1305(h("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"), b"Cryptographic Forum Research Group").hex(), "a8061dc1305136c6c22b8baf0c0127a9")
    check("RFC 8439 2.3.2 chacha20 block", chacha20_block(bytes(range(32)), 1, h("000000090000004a00000000"))[:16].hex(), "10f1e7e4d13b5915500fdd1fa32071c4")
    for t in vec("hc640_v3_block")["tests"]:
        check("v3 block", v3_encrypt(v3_round_keys(h(t["key"])), h(t["pt"])).hex(), t["ct"])
    for t in vec("xhc640_poly1305")["tests"]:
        c, tag = xhc640_seal(h(t["key"]), h(t["nonce"]), h(t["aad"]), h(t["pt"]))
        check("XHC640-Poly1305", (c.hex(), tag.hex()), (t["ct"], t["tag"]))
    for t in vec("hc640_v4_block")["tests"]:
        check("v4 block", v4_block(h(t["key"]), h(t["nonce"]), t["counter"]).hex(), t["block"])
    for t in vec("hc640v4_poly1305")["tests"]:
        c, tag = hc640v4_seal(h(t["key"]), h(t["nonce"]), h(t["aad"]), h(t["pt"]))
        check("HC640v4-Poly1305", (c.hex(), tag.hex()), (t["ct"], t["tag"]))
    for t in vec("suites")["tests"]:
        check(f"suite {t['suite']}", suite_seal(t["suite"], h(t["master"]), h(t["nonce"]), h(t["aad"]), h(t["pt"])).hex(), t["out"])
    g = vec("glyphs")
    words = open(os.path.join(root, "data", "hc640_words.txt")).read().split()
    check("word list sha256", hashlib.sha256(open(os.path.join(root, "data", "hc640_words.txt"), "rb").read()).hexdigest(), g["word_list_sha256"])
    for t in g["encoding"]:
        check("glyph encoding", glyph_encode(h(t["bytes"])), t["glyphs"])
    for t in g["fingerprints"]:
        check("fingerprint words", fingerprint_words(h(t["fingerprint"]), words), t["words"])
    print(f"{ok} vectors match, {fail} mismatches")
    sys.exit(1 if fail else 0)

if __name__ == "__main__":
    main()
