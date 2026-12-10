import hashlib
import hmac
import unicodedata
from dataclasses import dataclass

from Crypto.Hash import RIPEMD160

from .curve import G, N, Point, add, deserialize_public_key, private_to_public, scalar_mul, serialize_public_key

HARDENED_OFFSET = 0x80000000


def mnemonic_to_seed(mnemonic, passphrase=""):
    m = unicodedata.normalize("NFKD", mnemonic).encode()
    salt = unicodedata.normalize("NFKD", "mnemonic" + passphrase).encode()
    return hashlib.pbkdf2_hmac("sha512", m, salt, 2048)


def entropy_to_mnemonic(entropy, wordlist):
    if len(entropy) not in (16, 20, 24, 28, 32):
        raise ValueError("entropy must be 128-256 bits")
    bits = len(entropy) * 8
    cs = bits // 32
    checksum = hashlib.sha256(entropy).digest()[0] >> (8 - cs)
    value = (int.from_bytes(entropy, "big") << cs) | checksum
    count = (bits + cs) // 11
    return [wordlist[(value >> (11 * (count - 1 - i))) & 0x7FF] for i in range(count)]


def mnemonic_to_entropy(words, wordlist):
    if isinstance(words, str):
        words = words.split()
    value = 0
    for w in words:
        value = (value << 11) | wordlist.index(w)
    total = len(words) * 11
    cs = total // 33
    bits = total - cs
    entropy = (value >> cs).to_bytes(bits // 8, "big")
    checksum = value & ((1 << cs) - 1)
    if hashlib.sha256(entropy).digest()[0] >> (8 - cs) != checksum:
        raise ValueError("bad mnemonic checksum")
    return entropy


def hash160(data):
    return RIPEMD160.new(hashlib.sha256(data).digest()).digest()


@dataclass(frozen=True)
class ExtendedKey:
    key: int | None
    chain_code: bytes
    public_point: Point
    depth: int = 0
    index: int = 0
    parent_fingerprint: bytes = b"\x00\x00\x00\x00"

    @property
    def is_private(self):
        return self.key is not None

    def neuter(self):
        return ExtendedKey(None, self.chain_code, self.public_point, self.depth, self.index, self.parent_fingerprint)

    def fingerprint(self):
        return hash160(serialize_public_key(self.public_point))[:4]


def master_key_from_seed(seed):
    i = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k = int.from_bytes(i[:32], "big")
    if not 1 <= k < N:
        raise ValueError("invalid master key")
    return ExtendedKey(k, i[32:], private_to_public(k))


def derive_child(parent, index):
    hardened = index >= HARDENED_OFFSET
    if hardened:
        if not parent.is_private:
            raise ValueError("cannot derive a hardened child from a public key")
        data = b"\x00" + parent.key.to_bytes(32, "big") + index.to_bytes(4, "big")
    else:
        data = serialize_public_key(parent.public_point) + index.to_bytes(4, "big")
    i = hmac.new(parent.chain_code, data, hashlib.sha512).digest()
    il = int.from_bytes(i[:32], "big")
    if il >= N:
        raise ValueError("invalid child, use the next index")
    fp = parent.fingerprint()
    if parent.is_private:
        k = (il + parent.key) % N
        if k == 0:
            raise ValueError("invalid child, use the next index")
        return ExtendedKey(k, i[32:], private_to_public(k), parent.depth + 1, index, fp)
    pt = add(scalar_mul(il, G), parent.public_point)
    if pt.is_infinity:
        raise ValueError("invalid child, use the next index")
    return ExtendedKey(None, i[32:], pt, parent.depth + 1, index, fp)


def parse_path(path):
    parts = path.split("/")
    if parts[0] != "m":
        raise ValueError("path must start with m")
    result = []
    for p in parts[1:]:
        if p.endswith("'") or p.endswith("h"):
            result.append(int(p[:-1]) + HARDENED_OFFSET)
        else:
            result.append(int(p))
    return result


def format_path(indices):
    parts = ["m"]
    for i in indices:
        parts.append(f"{i - HARDENED_OFFSET}'" if i >= HARDENED_OFFSET else str(i))
    return "/".join(parts)


def derive_path(root, path):
    node = root
    for i in parse_path(path):
        node = derive_child(node, i)
    return node


def ethereum_account(mnemonic, index=0, passphrase=""):
    root = master_key_from_seed(mnemonic_to_seed(mnemonic, passphrase))
    return derive_path(root, f"m/44'/60'/0'/0/{index}")


def recover_parent_private_key(parent_xpub, child_key, index):
    if index >= HARDENED_OFFSET:
        raise ValueError("hardened children are immune to this attack")
    data = serialize_public_key(parent_xpub.public_point) + index.to_bytes(4, "big")
    il = int.from_bytes(hmac.new(parent_xpub.chain_code, data, hashlib.sha512).digest()[:32], "big")
    return (child_key - il) % N


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
XPRV = bytes.fromhex("0488ade4")
XPUB = bytes.fromhex("0488b21e")


def b58check_encode(data):
    data += hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
    n = int.from_bytes(data, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + s


def b58check_decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    pad = len(s) - len(s.lstrip("1"))
    data = b"\x00" * pad + n.to_bytes((n.bit_length() + 7) // 8, "big")
    body, check = data[:-4], data[-4:]
    if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != check:
        raise ValueError("bad base58 checksum")
    return body


def export_key(node, private=True):
    if private and not node.is_private:
        raise ValueError("no private key")
    head = (XPRV if private else XPUB) + bytes([node.depth]) + node.parent_fingerprint + node.index.to_bytes(4, "big")
    if private:
        key = b"\x00" + node.key.to_bytes(32, "big")
    else:
        key = serialize_public_key(node.public_point)
    return b58check_encode(head + node.chain_code + key)


def import_key(s):
    data = b58check_decode(s)
    if len(data) != 78:
        raise ValueError("bad length")
    version, depth, fp, index, chain, key = data[:4], data[4], data[5:9], int.from_bytes(data[9:13], "big"), data[13:45], data[45:]
    if version == XPRV:
        k = int.from_bytes(key[1:], "big")
        return ExtendedKey(k, chain, private_to_public(k), depth, index, fp)
    if version == XPUB:
        return ExtendedKey(None, chain, deserialize_public_key(key), depth, index, fp)
    raise ValueError("unknown version")
