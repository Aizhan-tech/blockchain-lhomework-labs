from Crypto.Hash import keccak

from .curve import private_to_public, serialize_public_key


def keccak256(data):
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def public_key_to_address(pub):
    raw = serialize_public_key(pub, compressed=False)[1:]
    return "0x" + keccak256(raw)[-20:].hex()


def to_checksum_address(addr):
    addr = addr.lower().removeprefix("0x")
    if len(addr) != 40 or any(c not in "0123456789abcdef" for c in addr):
        raise ValueError("address must be 20 bytes of hex")
    h = keccak256(addr.encode()).hex()
    out = ""
    for c, hc in zip(addr, h):
        out += c.upper() if int(hc, 16) >= 8 else c
    return "0x" + out


def is_valid_checksum_address(addr):
    body = addr.removeprefix("0x")
    if body == body.lower() or body == body.upper():
        return len(body) == 40
    return to_checksum_address(addr) == addr


def address_from_private_key(d):
    return to_checksum_address(public_key_to_address(private_to_public(d)))
