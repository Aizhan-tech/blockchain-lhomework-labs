from dataclasses import dataclass

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
A = 0
B = 7


@dataclass(frozen=True)
class Point:
    x: int | None
    y: int | None

    @property
    def is_infinity(self):
        return self.x is None


INFINITY = Point(None, None)
G = Point(
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def inverse_mod(a, m=P):
    if a % m == 0:
        raise ZeroDivisionError("0 has no inverse")
    return pow(a, m - 2, m)


def is_on_curve(pt):
    if pt.is_infinity:
        return True
    return (pt.y * pt.y - pt.x ** 3 - A * pt.x - B) % P == 0


def negate(pt):
    if pt.is_infinity:
        return pt
    return Point(pt.x, (-pt.y) % P)


def double(pt):
    if pt.is_infinity or pt.y == 0:
        return INFINITY
    lam = (3 * pt.x * pt.x + A) * inverse_mod(2 * pt.y) % P
    x = (lam * lam - 2 * pt.x) % P
    y = (lam * (pt.x - x) - pt.y) % P
    return Point(x, y)


def add(p1, p2):
    if p1.is_infinity:
        return p2
    if p2.is_infinity:
        return p1
    if p1.x == p2.x:
        if (p1.y + p2.y) % P == 0:
            return INFINITY
        return double(p1)
    lam = (p2.y - p1.y) * inverse_mod(p2.x - p1.x) % P
    x = (lam * lam - p1.x - p2.x) % P
    y = (lam * (p1.x - x) - p1.y) % P
    return Point(x, y)


def scalar_mul(k, pt):
    result = INFINITY
    addend = pt
    while k > 0:
        if k & 1:
            result = add(result, addend)
        addend = double(addend)
        k >>= 1
    return result


def scalar_mul_ladder(k, pt):
    r0 = INFINITY
    r1 = pt
    for i in reversed(range(256)):
        if (k >> i) & 1:
            r0 = add(r0, r1)
            r1 = double(r1)
        else:
            r1 = add(r0, r1)
            r0 = double(r0)
    return r0


def private_to_public(d):
    if not 1 <= d < N:
        raise ValueError("private key out of range")
    return scalar_mul(d, G)


def serialize_public_key(pt, compressed=True):
    x = pt.x.to_bytes(32, "big")
    if compressed:
        return bytes([2 + (pt.y & 1)]) + x
    return b"\x04" + x + pt.y.to_bytes(32, "big")


def y_from_x(x, odd):
    alpha = (pow(x, 3, P) + B) % P
    y = pow(alpha, (P + 1) // 4, P)
    if y * y % P != alpha:
        raise ValueError("x does not correspond to a point on the curve")
    if (y & 1) != odd:
        y = P - y
    return y


def deserialize_public_key(data):
    if len(data) == 33 and data[0] in (2, 3):
        x = int.from_bytes(data[1:], "big")
        if x >= P:
            raise ValueError("x is not on the curve")
        return Point(x, y_from_x(x, data[0] & 1))
    if len(data) == 65 and data[0] == 4:
        pt = Point(int.from_bytes(data[1:33], "big"), int.from_bytes(data[33:], "big"))
        if not is_on_curve(pt):
            raise ValueError("point is not on the curve")
        return pt
    raise ValueError("bad public key encoding")
