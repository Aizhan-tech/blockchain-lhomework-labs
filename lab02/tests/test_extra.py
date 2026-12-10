import hashlib
import secrets

import pytest

from crypto_lab import ecdsa, hdwallet
from crypto_lab.curve import (
    G, INFINITY, N, P, Point, add, deserialize_public_key, double, negate,
    private_to_public, scalar_mul, scalar_mul_ladder, serialize_public_key,
)

PRIV = 0xC0FFEE00BADC0DE1234567890ABCDEF1122334455667788990AABBCCDDEEFF00
MSG_A = hashlib.sha256(b"message A").digest()
MSG_B = hashlib.sha256(b"message B").digest()


def test_ladder_20_random_scalars():
    for _ in range(20):
        k = secrets.randbelow(N - 1) + 1
        assert scalar_mul(k, G) == scalar_mul_ladder(k, G)


def test_point_plus_infinity_and_negation():
    pt = private_to_public(12345)
    assert add(pt, INFINITY) == pt
    assert add(pt, negate(pt)).is_infinity


def test_doubling_y_zero_gives_infinity():
    assert double(Point(5, 0)).is_infinity


def test_compressed_g():
    data = serialize_public_key(G, True)
    assert data.hex() == "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    assert serialize_public_key(G, False)[0] == 4
    assert len(serialize_public_key(G, False)) == 65


def test_uncompressed_off_curve_rejected():
    data = b"\x04" + G.x.to_bytes(32, "big") + ((G.y + 1) % P).to_bytes(32, "big")
    with pytest.raises(ValueError):
        deserialize_public_key(data)


def test_signatures_fail_with_wrong_key_or_message():
    sig = ecdsa.sign(PRIV, MSG_A)
    assert not ecdsa.verify(private_to_public(PRIV), MSG_B, sig)
    assert not ecdsa.verify(private_to_public(7), MSG_A, sig)


@pytest.mark.parametrize("flip1,flip2", [(False, False), (True, False), (False, True), (True, True)])
def test_nonce_reuse_all_four_low_s_combinations(flip1, flip2):
    k = secrets.randbelow(N - 1) + 1
    s1 = ecdsa.sign(PRIV, MSG_A, nonce=k, enforce_low_s=False)
    s2 = ecdsa.sign(PRIV, MSG_B, nonce=k, enforce_low_s=False)
    a = N - s1.s if flip1 else s1.s
    b = N - s2.s if flip2 else s2.s
    assert ecdsa.recover_private_key_from_nonce_reuse(s1.r, a, MSG_A, b, MSG_B) == PRIV


@pytest.mark.parametrize("delta", [1, secrets.randbelow(2**64) + 2])
def test_related_nonce_attack(delta):
    k = secrets.randbelow(N // 2) + 1
    s1 = ecdsa.sign(PRIV, MSG_A, nonce=k)
    s2 = ecdsa.sign(PRIV, MSG_B, nonce=k + delta)
    assert s1.r != s2.r
    assert ecdsa.recover_private_key_from_related_nonces(s1, MSG_A, s2, MSG_B, delta) == PRIV


def test_hardened_child_gives_wrong_key_if_attack_forced():
    root = hdwallet.master_key_from_seed(hdwallet.mnemonic_to_seed("abandon " * 11 + "about"))
    account = hdwallet.derive_path(root, "m/44'/60'/0'")
    child = hdwallet.derive_child(account, hdwallet.HARDENED_OFFSET)
    with pytest.raises(ValueError, match="immune"):
        hdwallet.recover_parent_private_key(account.neuter(), child.key, hdwallet.HARDENED_OFFSET)


BIP32_SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
BIP32_VECTORS = [
    ("m",
     "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
     "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"),
    ("m/0'",
     "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
     "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7"),
    ("m/0'/1",
     "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ",
     "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs"),
]


@pytest.mark.parametrize("path,xpub,xprv", BIP32_VECTORS)
def test_bip32_vector_1(path, xpub, xprv):
    node = hdwallet.derive_path(hdwallet.master_key_from_seed(BIP32_SEED), path)
    assert hdwallet.export_key(node, private=False) == xpub
    assert hdwallet.export_key(node, private=True) == xprv
    assert hdwallet.import_key(xprv) == node
    assert hdwallet.import_key(xpub) == node.neuter()
