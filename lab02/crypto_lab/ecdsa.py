import hashlib
import hmac
from dataclasses import dataclass

from .curve import G, N, Point, add, inverse_mod, negate, private_to_public, scalar_mul, y_from_x


@dataclass(frozen=True)
class Signature:
    r: int
    s: int
    recovery_id: int = 0

    def to_bytes(self):
        return self.r.to_bytes(32, "big") + self.s.to_bytes(32, "big")

    def to_der(self):
        def der_int(v):
            b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
            if b[0] & 0x80:
                b = b"\x00" + b
            return b"\x02" + bytes([len(b)]) + b

        body = der_int(self.r) + der_int(self.s)
        return b"\x30" + bytes([len(body)]) + body


def check_hash(msg_hash):
    if len(msg_hash) != 32:
        raise ValueError("message hash must be 32 bytes")
    return int.from_bytes(msg_hash, "big")


def rfc6979_nonce(d, msg_hash):
    x = d.to_bytes(32, "big")
    h = (int.from_bytes(msg_hash, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        nonce = int.from_bytes(v, "big")
        if 1 <= nonce < N:
            return nonce
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign(d, msg_hash, nonce=None, enforce_low_s=True):
    z = check_hash(msg_hash)
    if not 1 <= d < N:
        raise ValueError("private key out of range")
    k = nonce if nonce is not None else rfc6979_nonce(d, msg_hash)
    R = scalar_mul(k, G)
    r = R.x % N
    s = inverse_mod(k, N) * (z + r * d) % N
    if r == 0 or s == 0:
        raise ValueError("bad nonce, try another one")
    recovery_id = (R.y & 1) | (2 if R.x >= N else 0)
    if enforce_low_s and s > N // 2:
        s = N - s
        recovery_id ^= 1
    return Signature(r, s, recovery_id)


def verify(pub, msg_hash, sig):
    z = check_hash(msg_hash)
    if not (1 <= sig.r < N and 1 <= sig.s < N):
        return False
    w = inverse_mod(sig.s, N)
    u1 = z * w % N
    u2 = sig.r * w % N
    X = add(scalar_mul(u1, G), scalar_mul(u2, pub))
    if X.is_infinity:
        return False
    return X.x % N == sig.r


def recover_public_key(msg_hash, sig):
    z = check_hash(msg_hash)
    x = sig.r + (sig.recovery_id >> 1) * N
    R = Point(x, y_from_x(x, sig.recovery_id & 1))
    r_inv = inverse_mod(sig.r, N)
    sR = scalar_mul(sig.s, R)
    zG = negate(scalar_mul(z, G))
    return scalar_mul(r_inv, add(sR, zG))


def looks_like_nonce_reuse(sig1, sig2):
    return sig1.r == sig2.r


def recover_private_key_from_nonce_reuse(r, s1, msg1, s2, msg2):
    z1 = check_hash(msg1)
    z2 = check_hash(msg2)
    for a in (s1, N - s1):
        for b in (s2, N - s2):
            if a == b:
                continue
            k = (z1 - z2) * inverse_mod(a - b, N) % N
            d = (a * k - z1) * inverse_mod(r, N) % N
            if d == 0:
                continue
            pub = private_to_public(d)
            if verify(pub, msg1, Signature(r, s1)) and verify(pub, msg2, Signature(r, s2)):
                return d
    raise ValueError("could not recover the key")


def recover_private_key_from_related_nonces(sig1, msg1, sig2, msg2, delta):
    z1 = check_hash(msg1)
    z2 = check_hash(msg2)
    r1, r2 = sig1.r, sig2.r
    for s1 in (sig1.s, N - sig1.s):
        for s2 in (sig2.s, N - sig2.s):
            top = (s1 * z2 - s1 * s2 * delta - s2 * z1) % N
            bottom = (s2 * r1 - s1 * r2) % N
            if bottom == 0:
                continue
            d = top * inverse_mod(bottom, N) % N
            if d == 0:
                continue
            pub = private_to_public(d)
            if verify(pub, msg1, sig1) and verify(pub, msg2, sig2):
                return d
    raise ValueError("could not recover the key")
