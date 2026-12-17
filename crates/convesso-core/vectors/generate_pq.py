"""Generates pq-v2.json: the vectors of convesso's post-quantum upgrade (PROTOCOL.md §3).

    python crates/convesso-core/vectors/generate_pq.py

ML-KEM-768 is implemented here from FIPS 203 in pure Python, with only the standard library
(SHA3-256, SHA3-512, SHAKE128 and SHAKE256 come from hashlib), so that one implementation
independent of both RustCrypto's `ml-kem` and mlkem-native backs every vector. Before anything
is written, it is checked against NIST's ACVP vectors for ML-KEM-768 (key generation,
encapsulation, decapsulation with implicit rejection, and the encapsulation key check), kept in
fips203-acvp-768.json with their source. If any check fails, nothing is written. The output is
deterministic and committed.

It also writes firmware/src/mlkem_vectors.rs: the ML-KEM cases as Rust constants, so that the
vectors firmware checks mlkem-native against them under QEMU.
"""

import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).parent
sys.path.insert(0, str(HERE))

# --- ML-KEM-768 (FIPS 203) -------------------------------------------------------------------

N = 256
Q = 3329
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4

EK_LEN = 384 * K + 32  # 1,184
DK_LEN = 768 * K + 96  # 2,400
CT_LEN = 32 * (DU * K + DV)  # 1,088


def bitrev7(i):
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(17, bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * bitrev7(i) + 1, Q) for i in range(128)]


def ntt(f):
    """Algorithm 9."""
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inverse(f):
    """Algorithm 10."""
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def multiply_ntts(f, g):
    """Algorithms 11 and 12."""
    h = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def sub(f, g):
    return [(a - b) % Q for a, b in zip(f, g)]


def byte_encode(f, d):
    """Algorithm 5: 256 integers of d bits, little-endian bit order."""
    bits = []
    for a in f:
        for _ in range(d):
            bits.append(a & 1)
            a >>= 1
    out = bytearray(len(bits) // 8)
    for i, b in enumerate(bits):
        out[i // 8] |= b << (i % 8)
    return bytes(out)


def byte_decode(data, d):
    """Algorithm 6."""
    m = (1 << d) if d < 12 else Q
    bits = [(data[i // 8] >> (i % 8)) & 1 for i in range(len(data) * 8)]
    return [sum(bits[i * d + j] << j for j in range(d)) % m for i in range(N)]


def compress(x, d):
    return ((x << d) + Q // 2) // Q % (1 << d)


def decompress(y, d):
    return (y * Q + (1 << (d - 1))) >> d


def sample_ntt(seed):
    """Algorithm 7: rejection sampling from SHAKE128(seed)."""
    length = 840
    while True:
        stream = hashlib.shake_128(seed).digest(length)
        a = []
        pos = 0
        while len(a) < N and pos + 3 <= len(stream):
            c0, c1, c2 = stream[pos], stream[pos + 1], stream[pos + 2]
            pos += 3
            d1 = c0 + 256 * (c1 % 16)
            d2 = c1 // 16 + 16 * c2
            if d1 < Q:
                a.append(d1)
            if d2 < Q and len(a) < N:
                a.append(d2)
        if len(a) == N:
            return a
        length *= 2


def sample_cbd(data, eta):
    """Algorithm 8."""
    bits = [(data[i // 8] >> (i % 8)) & 1 for i in range(len(data) * 8)]
    return [
        (sum(bits[2 * i * eta + j] for j in range(eta))
         - sum(bits[2 * i * eta + eta + j] for j in range(eta))) % Q
        for i in range(N)
    ]


def prf(eta, s, b):
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


def h(s):
    return hashlib.sha3_256(s).digest()


def j(s):
    return hashlib.shake_256(s).digest(32)


def g(s):
    out = hashlib.sha3_512(s).digest()
    return out[:32], out[32:]


def matrix(rho):
    """A-hat, with A[i][j] = SampleNTT(rho || j || i)."""
    return [[sample_ntt(rho + bytes([jj, ii])) for jj in range(K)] for ii in range(K)]


def pke_keygen(d):
    """Algorithm 13."""
    rho, sigma = g(d + bytes([K]))
    a = matrix(rho)
    n = 0
    s = []
    for _ in range(K):
        s.append(sample_cbd(prf(ETA1, sigma, n), ETA1))
        n += 1
    e = []
    for _ in range(K):
        e.append(sample_cbd(prf(ETA1, sigma, n), ETA1))
        n += 1
    s_hat = [ntt(x) for x in s]
    e_hat = [ntt(x) for x in e]
    t_hat = []
    for i in range(K):
        acc = [0] * N
        for jj in range(K):
            acc = add(acc, multiply_ntts(a[i][jj], s_hat[jj]))
        t_hat.append(add(acc, e_hat[i]))
    ek = b"".join(byte_encode(t, 12) for t in t_hat) + rho
    dk = b"".join(byte_encode(s, 12) for s in s_hat)
    return ek, dk


def pke_encrypt(ek, m, r):
    """Algorithm 14."""
    t_hat = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(K)]
    rho = ek[384 * K:]
    a = matrix(rho)
    n = 0
    y = []
    for _ in range(K):
        y.append(sample_cbd(prf(ETA1, r, n), ETA1))
        n += 1
    e1 = []
    for _ in range(K):
        e1.append(sample_cbd(prf(ETA2, r, n), ETA2))
        n += 1
    e2 = sample_cbd(prf(ETA2, r, n), ETA2)
    y_hat = [ntt(x) for x in y]
    u = []
    for i in range(K):
        acc = [0] * N
        for jj in range(K):
            acc = add(acc, multiply_ntts(a[jj][i], y_hat[jj]))
        u.append(add(ntt_inverse(acc), e1[i]))
    mu = [decompress(b, 1) for b in byte_decode(m, 1)]
    acc = [0] * N
    for i in range(K):
        acc = add(acc, multiply_ntts(t_hat[i], y_hat[i]))
    v = add(add(ntt_inverse(acc), e2), mu)
    c1 = b"".join(byte_encode([compress(x, DU) for x in p], DU) for p in u)
    c2 = byte_encode([compress(x, DV) for x in v], DV)
    return c1 + c2


def pke_decrypt(dk, c):
    """Algorithm 15."""
    c1, c2 = c[:32 * DU * K], c[32 * DU * K:]
    u = [[decompress(x, DU) for x in byte_decode(c1[32 * DU * i:32 * DU * (i + 1)], DU)]
         for i in range(K)]
    v = [decompress(x, DV) for x in byte_decode(c2, DV)]
    s_hat = [byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(K)]
    acc = [0] * N
    for i in range(K):
        acc = add(acc, multiply_ntts(s_hat[i], ntt(u[i])))
    w = sub(v, ntt_inverse(acc))
    return byte_encode([compress(x, 1) for x in w], 1)


def kem_keygen(d, z):
    """Algorithm 16: the key pair from the 64-byte seed d || z."""
    ek, dk_pke = pke_keygen(d)
    return ek, dk_pke + ek + h(ek) + z


def kem_encaps(ek, m):
    """Algorithm 17: from 32 bytes of coins m; returns (shared secret, ciphertext)."""
    key, r = g(m + h(ek))
    return key, pke_encrypt(ek, m, r)


def kem_decaps(dk, c):
    """Algorithm 18, with implicit rejection."""
    dk_pke = dk[:384 * K]
    ek = dk[384 * K:768 * K + 32]
    hek = dk[768 * K + 32:768 * K + 64]
    z = dk[768 * K + 64:]
    m = pke_decrypt(dk_pke, c)
    key, r = g(m + hek)
    rejected = j(z + c)
    return key if pke_encrypt(ek, m, r) == c else rejected


def ek_is_valid(ek):
    """The encapsulation key check of FIPS 203 §7.2: length and modulus."""
    if len(ek) != EK_LEN:
        return False
    body = ek[:384 * K]
    return all(
        byte_encode(byte_decode(body[384 * i:384 * (i + 1)], 12), 12) == body[384 * i:384 * (i + 1)]
        for i in range(K)
    )


def check_mlkem():
    """Every ML-KEM-768 case of the ACVP sample, or SystemExit."""
    acvp = json.loads((HERE / "fips203-acvp-768.json").read_text())
    x = bytes.fromhex
    for case in acvp["keyGen"]:
        ek, dk = kem_keygen(x(case["d"]), x(case["z"]))
        if ek.hex().upper() != case["ek"].upper() or dk.hex().upper() != case["dk"].upper():
            raise SystemExit(f"ML-KEM keyGen tcId {case['tcId']} differs from ACVP")
    for case in acvp["encapsulation"]:
        key, c = kem_encaps(x(case["ek"]), x(case["m"]))
        if c.hex().upper() != case["c"].upper() or key.hex().upper() != case["k"].upper():
            raise SystemExit(f"ML-KEM encapsulation tcId {case['tcId']} differs from ACVP")
    for case in acvp["decapsulation"]:
        key = kem_decaps(x(case["dk"]), x(case["c"]))
        if key.hex().upper() != case["k"].upper():
            raise SystemExit(f"ML-KEM decapsulation tcId {case['tcId']} differs from ACVP")
    for case in acvp["encapsulationKeyCheck"]:
        if ek_is_valid(x(case["ek"])) != case["testPassed"]:
            raise SystemExit(f"ML-KEM encapsulation key check tcId {case['tcId']} differs from ACVP")
    return sum(len(acvp[k]) for k in ("keyGen", "encapsulation", "decapsulation", "encapsulationKeyCheck"))


# --- X25519 (RFC 7748) and Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s ------------------------------

import hmac  # noqa: E402
import struct  # noqa: E402

import generate_dos as aead  # noqa: E402  (the shared pure-Python ChaCha20-Poly1305)

P25519 = 2**255 - 19


def x25519(k, u=(9).to_bytes(32, "little")):
    """RFC 7748 §5, with the scalar clamped."""
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb = a * a % P25519, b * b % P25519
        e = (aa - bb) % P25519
        da, cb = d * a % P25519, c * b % P25519
        x3, z3 = (da + cb) ** 2 % P25519, x1 * (da - cb) ** 2 % P25519
        x2, z2 = aa * bb % P25519, e * (aa + 121665 * e) % P25519
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P25519 - 2, P25519) % P25519).to_bytes(32, "little")


def check_x25519():
    scalar = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
    u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    expected = "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    if x25519(scalar, u).hex() != expected:
        raise SystemExit("X25519 differs from RFC 7748 §5.2")


PROTOCOL_NAME = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"


def blake2s(data):
    return hashlib.blake2s(data, digest_size=32).digest()


def hkdf(chaining_key, ikm, outputs):
    """Noise's HKDF over HMAC-BLAKE2s."""
    temp = hmac.new(chaining_key, ikm, hashlib.blake2s).digest()
    out, prev = [], b""
    for i in range(1, outputs + 1):
        prev = hmac.new(temp, prev + bytes([i]), hashlib.blake2s).digest()
        out.append(prev)
    return out


def aead_seal(key, counter, ad, plaintext):
    nonce = b"\x00" * 4 + struct.pack("<Q", counter)
    ciphertext, tag = aead.chacha20_poly1305_seal(key, nonce, plaintext, ad)
    return ciphertext + tag


class Symmetric:
    """Noise's SymmetricState, for one side of IKpsk2."""

    def __init__(self, prologue):
        self.h = blake2s(PROTOCOL_NAME)
        self.ck = self.h
        self.k = None
        self.n = 0
        self.mix_hash(prologue)

    def mix_hash(self, data):
        self.h = blake2s(self.h + data)

    def mix_key(self, ikm):
        self.ck, self.k = hkdf(self.ck, ikm, 2)
        self.n = 0

    def mix_key_and_hash(self, ikm):
        self.ck, temp_h, self.k = hkdf(self.ck, ikm, 3)
        self.mix_hash(temp_h)
        self.n = 0

    def encrypt_and_hash(self, plaintext):
        ciphertext = aead_seal(self.k, self.n, self.h, plaintext)
        self.n += 1
        self.mix_hash(ciphertext)
        return ciphertext

    def split(self):
        return hkdf(self.ck, b"", 2)


def prologue(version, kind, context):
    return b"convesso" + bytes([version, kind, len(context)]) + context


def mac1(address, prefix):
    key = blake2s(b"convesso-mac1" + address)
    return hashlib.blake2s(prefix, key=key, digest_size=16).digest()


def handshake(version, kind, context, initiator, responder, e_i, e_r, index_i, index_r,
              plaintext, decision, psk):
    """One IKpsk2 handshake, both sides played: the first contact, the response, and the state
    after it (chaining key, handshake hash, the initiator's and responder's sending keys)."""
    s_i, s_i_pub = initiator["x25519_scalar"], initiator["peer_id"]
    s_r, s_r_pub = responder["x25519_scalar"], responder["peer_id"]
    st = Symmetric(prologue(version, kind, context))
    st.mix_hash(s_r_pub)
    e_i_pub = x25519(e_i)
    st.mix_hash(e_i_pub)
    st.mix_key(e_i_pub)
    st.mix_key(x25519(e_i, s_r_pub))
    enc_s = st.encrypt_and_hash(s_i_pub)
    st.mix_key(x25519(s_i, s_r_pub))
    enc_payload = st.encrypt_and_hash(plaintext)
    body = bytes([version, kind]) + struct.pack("<Q", index_i) + e_i_pub + enc_s + enc_payload
    body += mac1(responder["address"], body)
    first_contact = body + b"\x00" * 16
    e_r_pub = x25519(e_r)
    st.mix_hash(e_r_pub)
    st.mix_key(e_r_pub)
    st.mix_key(x25519(e_r, e_i_pub))
    st.mix_key(x25519(e_r, s_i_pub))
    st.mix_key_and_hash(psk)
    enc_decision = st.encrypt_and_hash(decision)
    response = bytes([version, 0x02]) + struct.pack("<QQ", index_r, index_i) + e_r_pub + enc_decision
    send_i, send_r = st.split()
    return first_contact, response, st.ck, st.h, send_i, send_r


def identities():
    keys = json.loads((HERE / "identity.json").read_text())["keys"]
    out = []
    for key in keys:
        out.append({name: bytes.fromhex(key[name]) for name in ("address", "x25519_scalar", "peer_id")})
    return out


def check_v1():
    """The ten version 1 transcripts, each checked against snow when generated, reproduced."""
    ids = identities()
    transcripts = json.loads((HERE / "handshake-v1.json").read_text())["transcripts"]
    for t in transcripts:
        x = bytes.fromhex
        kind = 0x06 if t.get("renewal") else (0x05 if t.get("payload") is not None else 0x01)
        plaintext = x(t["freshness"]) + (x(t["payload"]) if t.get("payload") is not None else b"")
        fc, resp, _, h, _, _ = handshake(
            0x01, kind, x(t["context"]), ids[t["initiator_key"]], ids[t["responder_key"]],
            x(t["initiator_ephemeral"]), x(t["responder_ephemeral"]),
            t["initiator_index"], t["responder_index"], plaintext, x(t["decision"]),
            x(t["psk"]) if t["psk"] else b"\x00" * 32)
        binding_differs = t["channel_binding"] is not None and h.hex() != t["channel_binding"]
        if fc.hex() != t["first_contact"] or resp.hex() != t["response"] or binding_differs:
            raise SystemExit(f"version 1 transcript '{t['name']}' not reproduced")
    return len(transcripts)


# --- convesso v2 -------------------------------------------------------------------------------

ALG_MLKEM768 = 0x01
STATIC_HASH_CONTEXT = b"convesso pq static v2"


def pq_key_hash(alg_id, ek):
    """BLAKE2s-256 over the context, the algorithm id and the encapsulation key (D6)."""
    return hashlib.blake2s(STATIC_HASH_CONTEXT + bytes([alg_id]) + ek, digest_size=32).digest()


# Upgrade objects (inner type 0x09): kind, then the object.
KIND_EK_EPH = 0x01          # the initiator's ephemeral encapsulation key
KIND_EK_STATIC_I = 0x02     # the initiator's static encapsulation key, when asked for
KIND_CT_STATIC_R = 0x03     # the initiator's encapsulation to the responder's static key
KIND_CT_EPH = 0x81          # the responder's encapsulation to the ephemeral key
KIND_EK_STATIC_R = 0x82     # the responder's static encapsulation key, when asked for
KIND_CT_STATIC_I = 0x83     # the responder's encapsulation to the initiator's static key
# The objects the transcript holds, in canonical order: not the static keys, which travel only.
TRANSCRIPT_KINDS = (KIND_EK_EPH, KIND_CT_STATIC_R, KIND_CT_EPH, KIND_CT_STATIC_I)
# Upgrade state (inner type 0x0A): sent, received, flags. Bits name a side's own kinds:
# bit 0 the ephemeral one, bit 1 the static key, bit 2 the static ciphertext.
BIT = {KIND_EK_EPH: 1, KIND_EK_STATIC_I: 2, KIND_CT_STATIC_R: 4,
       KIND_CT_EPH: 1, KIND_EK_STATIC_R: 2, KIND_CT_STATIC_I: 4}
FLAG_NEED_STATIC = 0x01
# The sender holds the other side's state: what came before it and is missing was lost.
FLAG_HAVE_STATE = 0x02

INNER_ADDRESS = 0x08
INNER_OBJECT = 0x09
INNER_STATE = 0x0A
TRANSCRIPT_LABEL = b"convesso v2 transcript"
UPGRADE_LABEL = b"convesso v2 upgrade"
BINDING_LABEL = b"convesso v2 binding"
RESUME_LABEL = b"convesso v2 resume"


def transport(key, index, counter, inner, data):
    """A version 2 transport packet (PROTOCOL.md §5): header, then the sealed inner type and data."""
    header = bytes([0x02, 0x04]) + struct.pack("<QQ", index, counter)
    return header + aead_seal_header(key, counter, header, bytes([inner]) + data)


def aead_seal_header(key, counter, header, plaintext):
    nonce = b"\x00" * 4 + struct.pack("<Q", counter)
    ciphertext, tag = aead.chacha20_poly1305_seal(key, nonce, plaintext, header)
    return ciphertext + tag


def transcript_hash(noise_hash, index_i, index_r, objects, static_hashes):
    """D3: the Noise handshake hash, which carries the prologue (version, kind, context); the
    indices; the ephemeral key and the ciphertexts in canonical order of kind, each as its kind
    and its BLAKE2s-256, so that a side reduces each object to 32 bytes as it arrives, in any
    order; and the pq_key_hash of every static key encapsulated to, the responder's first. The
    static keys themselves (0x02, 0x82) are only carried: whether a key came from a cache or in
    a packet never changes T, and their hashes commit to them."""
    data = TRANSCRIPT_LABEL + noise_hash + struct.pack("<QQ", index_i, index_r)
    for kind in TRANSCRIPT_KINDS:
        if kind in objects:
            data += bytes([kind]) + blake2s(objects[kind])
    for hashed in static_hashes:
        data += hashed
    return blake2s(data)


def derive(ck, shared, transcript):
    """D3: the session keys and the resumption secret, from Noise's chaining key."""
    for secret in shared:
        ck, _ = hkdf(ck, secret, 2)
    ck, _ = hkdf(ck, transcript, 2)
    send_i, send_r, resumption = hkdf(ck, UPGRADE_LABEL, 3)
    return send_i, send_r, resumption


def renewal_psk(app_psk, resumption):
    """D9: the pre-shared key of a renewal, chained to the session."""
    return hkdf(resumption, app_psk + RESUME_LABEL, 1)[0]


def upgrade(case, ids):
    """One handshake and its upgrade, both sides played, with nothing lost. Returns the vector."""
    x = bytes.fromhex
    init, resp = ids[case["initiator_key"]], ids[case["responder_key"]]
    psk = x(case["psk"]) if case["psk"] else b"\x00" * 32
    if case.get("resumption"):
        psk = renewal_psk(psk, x(case["resumption"]))
    kind = 0x06 if case.get("renewal") else 0x01
    response_psk = psk
    if case.get("decision") == "020000":
        # The responder holds no session: it answers under the application's key alone.
        response_psk = x(case["psk"]) if case["psk"] else b"\x00" * 32
    fc, response, ck, h, k_i, k_r = handshake(
        0x02, kind, x(case["context"]), init, resp, x(case["initiator_ephemeral"]),
        x(case["responder_ephemeral"]), case["initiator_index"], case["responder_index"],
        x(case["freshness"]), x(case.get("decision", "000000")), response_psk)
    ii, ir = case["initiator_index"], case["responder_index"]
    eph_ek, eph_dk = kem_keygen(*(x(case["kem_ephemeral_seed"])[:32], x(case["kem_ephemeral_seed"])[32:]))
    stat_i = kem_keygen(x(case["kem_static_i_seed"])[:32], x(case["kem_static_i_seed"])[32:])
    stat_r = kem_keygen(x(case["kem_static_r_seed"])[:32], x(case["kem_static_r_seed"])[32:])
    packets, objects, shared, statics = [], {}, [], []
    counter_i = counter_r = 0

    def send_i(inner, data):
        nonlocal counter_i
        packets.append({"from": "initiator", "packet": transport(k_i, ir, counter_i, inner, data).hex()})
        counter_i += 1

    def send_r(inner, data):
        nonlocal counter_r
        packets.append({"from": "responder", "packet": transport(k_r, ii, counter_r, inner, data).hex()})
        counter_r += 1

    # RTT 2, the initiator's burst.
    objects[KIND_EK_EPH] = eph_ek
    send_i(INNER_OBJECT, bytes([KIND_EK_EPH]) + eph_ek)
    sent_i = BIT[KIND_EK_EPH] | (BIT[KIND_CT_STATIC_R] if case["static_r"] else 0)
    if case["static_r"] and not case["cold_cache"]:
        ss_r, ct_r = kem_encaps(stat_r[0], x(case["coins_static_r"]))
        objects[KIND_CT_STATIC_R] = ct_r
        send_i(INNER_OBJECT, bytes([KIND_CT_STATIC_R]) + ct_r)
    flags = FLAG_NEED_STATIC if (case["static_r"] and case["cold_cache"]) else 0
    send_i(INNER_STATE, bytes([sent_i, 0, flags]))
    # The responder's burst.
    ss_eph, ct_eph = kem_encaps(eph_ek, x(case["coins_eph"]))
    objects[KIND_CT_EPH] = ct_eph
    send_r(INNER_OBJECT, bytes([KIND_CT_EPH]) + ct_eph)
    sent_r = BIT[KIND_CT_EPH]
    if case["cold_cache"]:
        objects[KIND_EK_STATIC_R] = stat_r[0]
        send_r(INNER_OBJECT, bytes([KIND_EK_STATIC_R]) + stat_r[0])
        sent_r |= BIT[KIND_EK_STATIC_R]
    if case["static_i"]:
        ss_i, ct_i = kem_encaps(stat_i[0], x(case["coins_static_i"]))
        objects[KIND_CT_STATIC_I] = ct_i
        send_r(INNER_OBJECT, bytes([KIND_CT_STATIC_I]) + ct_i)
        sent_r |= BIT[KIND_CT_STATIC_I]
    received_r = sum(BIT[k] for k in (KIND_EK_EPH, KIND_EK_STATIC_I, KIND_CT_STATIC_R) if k in objects)
    send_r(INNER_STATE, bytes([sent_r, received_r, FLAG_HAVE_STATE]))
    # A cold cache: the initiator encapsulates to the key it was sent, half a round trip later.
    if case["static_r"] and case["cold_cache"]:
        ss_r, ct_r = kem_encaps(stat_r[0], x(case["coins_static_r"]))
        objects[KIND_CT_STATIC_R] = ct_r
        send_i(INNER_OBJECT, bytes([KIND_CT_STATIC_R]) + ct_r)
    shared.append(ss_eph)
    if case["static_r"]:
        shared.append(ss_r)
        statics.append(pq_key_hash(ALG_MLKEM768, stat_r[0]))
    if case["static_i"]:
        shared.append(ss_i)
        statics.append(pq_key_hash(ALG_MLKEM768, stat_i[0]))
    # Each side's decapsulations agree with the encapsulations.
    if kem_decaps(eph_dk, ct_eph) != ss_eph:
        raise SystemExit(f"{case['name']}: the ephemeral decapsulation disagrees")
    if case["static_r"] and kem_decaps(stat_r[1], objects[KIND_CT_STATIC_R]) != ss_r:
        raise SystemExit(f"{case['name']}: the responder's static decapsulation disagrees")
    if case["static_i"] and kem_decaps(stat_i[1], objects[KIND_CT_STATIC_I]) != ss_i:
        raise SystemExit(f"{case['name']}: the initiator's static decapsulation disagrees")
    transcript = transcript_hash(h, ii, ir, objects, statics)
    s_i, s_r, resumption = derive(ck, shared, transcript)
    # The first packet under the session keys: the initiator's address, which confirms.
    first = transport(s_i, ir, 0, INNER_ADDRESS, init["address"])
    vector = dict(case)
    vector.update({
        "first_contact": fc.hex(),
        "response": response.hex(),
        "noise_handshake_hash": h.hex(),
        "upgrade": packets,
        "transcript_hash": transcript.hex(),
        "session_send_initiator": s_i.hex(),
        "session_send_responder": s_r.hex(),
        "resumption_secret": resumption.hex(),
        "channel_binding": blake2s(BINDING_LABEL + transcript).hex(),
        "first_session_packet": first.hex(),
        "static_hashes": [hh.hex() for hh in statics],
        # What each KEM operation gives, for a test KEM that answers from the vector.
        "shared_secrets": {
            "ephemeral": ss_eph.hex(),
            **({"to_responder_static": ss_r.hex()} if case["static_r"] else {}),
            **({"to_initiator_static": ss_i.hex()} if case["static_i"] else {}),
        },
    })
    if case.get("resumption"):
        vector["renewal_psk"] = psk.hex()
    return vector


def seed(byte, length=64):
    return bytes([byte]) * length


def base_case(name, **fields):
    case = {
        "name": name,
        "initiator_key": 1,
        "responder_key": 0,
        "context": b"session".hex(),
        "psk": None,
        "initiator_ephemeral": seed(0x11, 32).hex(),
        "responder_ephemeral": seed(0x22, 32).hex(),
        "initiator_index": 0x30_3D_81_42_01_02_03_04,
        "responder_index": 0x42_DC_6E_6E_0A_0B_0C_0D,
        "freshness": "000029b39a0100800100000000000000",
        "kem_ephemeral_seed": seed(0x33).hex(),
        "kem_static_i_seed": seed(0x44).hex(),
        "kem_static_r_seed": seed(0x55).hex(),
        "coins_eph": seed(0x66, 32).hex(),
        "coins_static_r": seed(0x77, 32).hex(),
        "coins_static_i": seed(0x88, 32).hex(),
        "static_r": False,
        "static_i": False,
        "cold_cache": False,
    }
    case.update(fields)
    return case


def mlkem_vectors():
    """Keys, ciphertexts and secrets from seeds and coins, for every implementation to match."""
    out = []
    for n, (seed_byte, coins_byte) in enumerate([(0x01, 0x02), (0x5A, 0xA5), (0xFF, 0x00)]):
        ek, dk = kem_keygen(seed(seed_byte, 32), seed(seed_byte ^ 0x0F, 32))
        ss, ct = kem_encaps(ek, seed(coins_byte, 32))
        if kem_decaps(dk, ct) != ss:
            raise SystemExit("ML-KEM round trip failed")
        # The implicit rejection: the ciphertext with its first byte changed in one bit.
        rejected = kem_decaps(dk, bytes([ct[0] ^ 1]) + ct[1:])
        if rejected == ss:
            raise SystemExit("ML-KEM accepted a changed ciphertext")
        out.append({"d": seed(seed_byte, 32).hex(), "z": seed(seed_byte ^ 0x0F, 32).hex(),
                    "ek": ek.hex(), "dk": dk.hex(), "coins": seed(coins_byte, 32).hex(),
                    "ct": ct.hex(), "shared_secret": ss.hex(),
                    "rejected_shared_secret": rejected.hex(), "case": n})
    return out


FIRMWARE_OUT = HERE.parent.parent.parent / "firmware" / "src" / "mlkem_vectors.rs"


def rust_bytes(hex_text):
    return "&[" + ", ".join(f"0x{b:02x}" for b in bytes.fromhex(hex_text)) + "]"


def firmware_module(kems):
    """The ML-KEM cases as Rust constants, for the vectors firmware under QEMU."""
    lines = [
        "//! The ML-KEM-768 vectors of `crates/convesso-core/vectors/pq-v2.json` (PROTOCOL.md,",
        "//! section 3), as constants. Generated by `generate_pq.py`; do not edit.",
        "",
        "/// A key pair from its seed (`d ‖ z`), an encapsulation to it with `coins`, and the",
        "/// secret of the ciphertext with its first byte changed in one bit.",
        "pub struct Case {",
        "    pub seed: &'static [u8],",
        "    pub ek: &'static [u8],",
        "    pub dk: &'static [u8],",
        "    pub coins: &'static [u8],",
        "    pub ct: &'static [u8],",
        "    pub shared_secret: &'static [u8],",
        "    pub rejected_shared_secret: &'static [u8],",
        "}",
        "",
        "pub const CASES: &[Case] = &[",
    ]
    for k in kems:
        lines += [
            "    Case {",
            f"        seed: {rust_bytes(k['d'] + k['z'])},",
            f"        ek: {rust_bytes(k['ek'])},",
            f"        dk: {rust_bytes(k['dk'])},",
            f"        coins: {rust_bytes(k['coins'])},",
            f"        ct: {rust_bytes(k['ct'])},",
            f"        shared_secret: {rust_bytes(k['shared_secret'])},",
            f"        rejected_shared_secret: {rust_bytes(k['rejected_shared_secret'])},",
            "    },",
        ]
    lines.append("];")
    return "\n".join(lines) + "\n"


# The resumption secret of the session each renewal transcript renews.
TRANSCRIPT_RESUMPTION = bytes([0x7E]) * 32


def handshake_v2(ids):
    """The version 1 transcripts without a payload, as version 2: byte 0 and the prologue's
    version byte are 0x02. A first contact never carries a payload in version 2, so the
    transcripts of type 0x05 have no counterpart. The Noise handshake hash is not the channel
    binding any more: the binding covers the upgrade too (pq-v2.json)."""
    out = []
    for t in json.loads((HERE / "handshake-v1.json").read_text())["transcripts"]:
        if t.get("payload") is not None:
            continue
        x = bytes.fromhex
        kind = 0x06 if t.get("renewal") else 0x01
        # A renewal of live keys is answered under the key chained to the session (D9); one
        # without keys, 02 00 00, under the application's alone.
        psk = x(t["psk"]) if t["psk"] else b"\x00" * 32
        if t.get("renewal") and t["decision"] == "000000":
            psk = renewal_psk(psk, TRANSCRIPT_RESUMPTION)
        fc, resp, _, h, _, _ = handshake(
            0x02, kind, x(t["context"]), ids[t["initiator_key"]], ids[t["responder_key"]],
            x(t["initiator_ephemeral"]), x(t["responder_ephemeral"]),
            t["initiator_index"], t["responder_index"], x(t["freshness"]), x(t["decision"]), psk)
        v = {k: t[k] for k in ("name", "context", "decision", "freshness", "initiator_ephemeral",
                               "initiator_index", "initiator_key", "psk", "responder_ephemeral",
                               "responder_index", "responder_key")}
        if t.get("renewal"):
            v["renewal"] = True
            v["resumption"] = TRANSCRIPT_RESUMPTION.hex()
        v["first_contact"] = fc.hex()
        v["response"] = resp.hex()
        v["noise_handshake_hash"] = h.hex() if t["channel_binding"] is not None else None
        out.append(v)
    return {
        "description": (
            "Version 2 handshake transcripts (PROTOCOL.md, section 3): the first round trip, "
            "before the upgrade of pq-v2.json. Keys are indices into identity.json. Written by "
            "generate_pq.py and rebuilt byte for byte by convesso-core's tests, which check "
            "each message against snow; do not edit."
        ),
        "transcripts": out,
    }


def main():
    checked = check_mlkem()
    print(f"ML-KEM-768 matches {checked} ACVP cases")
    check_x25519()
    print(f"Noise reproduces the {check_v1()} version 1 transcripts")
    ids = identities()
    kems = mlkem_vectors()
    hashes = []
    for v in kems:
        for alg in (ALG_MLKEM768, 0x02):
            hashes.append({"alg_id": alg, "ek": v["ek"], "hash": pq_key_hash(alg, bytes.fromhex(v["ek"])).hex()})
    both = upgrade(base_case("an opening, both statics cached", static_r=True, static_i=True), ids)
    cases = [
        both,
        upgrade(base_case("an opening, the initiator authenticates the responder, under a PSK",
                          static_r=True, psk=seed(0x99, 32).hex()), ids),
        upgrade(base_case("an opening, ephemeral only"), ids),
        upgrade(base_case("an opening, both statics, the responder's not cached",
                          static_r=True, static_i=True, cold_cache=True), ids),
        upgrade(base_case("a renewal, chained to the first opening", renewal=True,
                          resumption=both["resumption_secret"],
                          initiator_ephemeral=seed(0x12, 32).hex(),
                          responder_ephemeral=seed(0x23, 32).hex(),
                          kem_ephemeral_seed=seed(0x34).hex(), coins_eph=seed(0x67, 32).hex()), ids),
        upgrade(base_case("a renewal the responder cannot chain, answered 02 00 00, then a full opening",
                          renewal=True, resumption=both["resumption_secret"], decision="020000",
                          static_r=True, static_i=True,
                          initiator_ephemeral=seed(0x13, 32).hex(),
                          responder_ephemeral=seed(0x24, 32).hex()), ids),
    ]
    # A cold cache moves the static key, never the result: the same opening with the
    # responder's key sent (case 3) derives what it derives with the key cached (case 0).
    for field in ("transcript_hash", "session_send_initiator", "session_send_responder",
                  "resumption_secret", "channel_binding"):
        if cases[3][field] != both[field]:
            raise SystemExit(f"a cold cache changed {field}")
    out = {
        "description": (
            "Version 2 post-quantum upgrade (PROTOCOL.md, section 3). Keys are indices into "
            "identity.json. ML-KEM-768 is FIPS 203, implemented in generate_pq.py and checked "
            "against NIST's ACVP vectors; the Noise handshake is checked by reproducing "
            "handshake-v1.json. Generated by generate_pq.py; do not edit."
        ),
        "alg_mlkem768": ALG_MLKEM768,
        "static_hash_context": STATIC_HASH_CONTEXT.hex(),
        "labels": {"transcript": TRANSCRIPT_LABEL.hex(), "upgrade": UPGRADE_LABEL.hex(),
                   "binding": BINDING_LABEL.hex(), "resume": RESUME_LABEL.hex()},
        "mlkem768": kems,
        "pq_key_hash": hashes,
        "transcripts": cases,
    }
    (HERE / "pq-v2.json").write_text(json.dumps(out, indent=1) + "\n", encoding="ascii", newline="\n")
    # The layout serde_json's pretty printer gives, so that convesso-core's tests rebuild the
    # file byte for byte from the Rust handshake.
    (HERE / "handshake-v2.json").write_text(
        json.dumps(handshake_v2(ids), indent=2, sort_keys=True) + "\n", encoding="ascii", newline="\n")
    FIRMWARE_OUT.write_text(firmware_module(kems), encoding="utf-8", newline="\n")
    print(f"wrote pq-v2.json: {len(kems)} ML-KEM cases, {len(hashes)} key hashes, {len(cases)} transcripts")
    print(f"wrote {FIRMWARE_OUT}")


if __name__ == "__main__":
    main()
