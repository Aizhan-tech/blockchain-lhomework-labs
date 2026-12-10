import hashlib
import secrets
import sys

from . import address, ecdsa, hdwallet, pqc
from .curve import G, N, add, double, is_on_curve, private_to_public, scalar_mul, scalar_mul_ladder

MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


def curve_demo():
    print("=== Part A: curve arithmetic ===")
    print("G on curve                      :", is_on_curve(G))
    two_g = double(G)
    print("2G.x                            :", hex(two_g.x))
    print("n*G is the identity             :", scalar_mul(N, G).is_infinity)
    print("(n-1)*G + G is the identity     :", add(scalar_mul(N - 1, G), G).is_infinity)
    print("G + G == 2*G                    :", add(G, G) == scalar_mul(2, G))
    ok = True
    for _ in range(20):
        k = secrets.randbelow(N - 1) + 1
        ok = ok and scalar_mul(k, G) == scalar_mul_ladder(k, G)
    print("double-and-add == ladder (20x)  :", ok)
    print()


def ecdsa_demo():
    print("=== Part B: ECDSA ===")
    d = 0xC0FFEE00BADC0DE1234567890ABCDEF1122334455667788990AABBCCDDEEFF00
    pub = private_to_public(d)
    print("private key d                   :", hex(d))
    print("address                         :", address.address_from_private_key(d))
    msg = hashlib.sha256(b"Lab 02 message").digest()
    sig = ecdsa.sign(d, msg)
    print("r                               :", hex(sig.r))
    print("s                               :", hex(sig.s))
    print("verifies                        :", ecdsa.verify(pub, msg, sig))
    print("reproducible across runs        :", sig == ecdsa.sign(d, msg))
    print("rejects a different message     :", not ecdsa.verify(pub, hashlib.sha256(b"other").digest(), sig))
    print("low-s enforced (s <= n/2)       :", sig.s <= N // 2)
    print("recovered key matches signer    :", ecdsa.recover_public_key(msg, sig) == pub)
    flipped = ecdsa.Signature(sig.r, N - sig.s, sig.recovery_id ^ 1)
    print("(r, n-s) also verifies          :", ecdsa.verify(pub, msg, flipped))
    print()

    print("--- nonce reuse attack ---")
    k = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF
    m1 = hashlib.sha256(b"pay Alice 1 BTC").digest()
    m2 = hashlib.sha256(b"pay Bob 2 BTC").digest()
    s1 = ecdsa.sign(d, m1, nonce=k)
    s2 = ecdsa.sign(d, m2, nonce=k)
    print("r1                              :", hex(s1.r))
    print("r2                              :", hex(s2.r))
    print("nonce reuse: identical r        :", ecdsa.looks_like_nonce_reuse(s1, s2))
    rec = ecdsa.recover_private_key_from_nonce_reuse(s1.r, s1.s, m1, s2.s, m2)
    print("original d                      :", hex(d))
    print("recovered d                     :", hex(rec))
    print("attack succeeded                :", rec == d)
    print()

    print("--- related nonce attack (k2 = k1 + 1) ---")
    s3 = ecdsa.sign(d, m2, nonce=k + 1)
    print("r values differ                 :", s1.r != s3.r)
    rec2 = ecdsa.recover_private_key_from_related_nonces(s1, m1, s3, m2, 1)
    print("recovered d                     :", hex(rec2))
    print("attack succeeded                :", rec2 == d)
    print()


def wallet_demo():
    print("=== Part C: HD wallet ===")
    seed = hdwallet.mnemonic_to_seed(MNEMONIC)
    print("mnemonic                        :", MNEMONIC)
    print("seed                            :", seed.hex())
    root = hdwallet.master_key_from_seed(seed)
    for i in range(3):
        node = hdwallet.derive_path(root, f"m/44'/60'/0'/0/{i}")
        addr = address.to_checksum_address(address.public_key_to_address(node.public_point))
        print(f"m/44'/60'/0'/0/{i}                :", addr)
    for p in ("correct horse", "correct horse "):
        node = hdwallet.ethereum_account(MNEMONIC, 0, p)
        addr = address.to_checksum_address(address.public_key_to_address(node.public_point))
        print(f"passphrase {p!r:<20} :", addr)
    print()

    print("--- parent key recovery ---")
    account = hdwallet.derive_path(root, "m/44'/60'/0'/0")
    xpub = account.neuter()
    child = hdwallet.derive_child(account, 0)
    print("published xpub                  :", hdwallet.export_key(xpub, private=False))
    print("leaked child key m/.../0/0      :", hex(child.key))
    parent = hdwallet.recover_parent_private_key(xpub, child.key, 0)
    print("recovered parent key            :", hex(parent))
    print("matches the real parent         :", parent == account.key)
    try:
        hdwallet.recover_parent_private_key(root.neuter(), 1, hdwallet.HARDENED_OFFSET)
    except ValueError as e:
        print("same attack on hardened child   :", e)
    watch = hdwallet.derive_child(xpub, 5).public_point == hdwallet.derive_child(account, 5).public_point
    print("xpub-derived address matches    :", watch)
    print()


def pqc_demo():
    print("=== Part D: post-quantum cost ===")
    print(pqc.comparison_table())
    print()
    print(pqc.exposure_report())
    print()


DEMOS = {"curve": curve_demo, "ecdsa": ecdsa_demo, "wallet": wallet_demo, "pqc": pqc_demo}

if len(sys.argv) > 1:
    DEMOS[sys.argv[1]]()
else:
    for f in DEMOS.values():
        f()
