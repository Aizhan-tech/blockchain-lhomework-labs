from dataclasses import dataclass

TX_OVERHEAD = 110
BLOCK_SIZE = 1_000_000
BLOCK_TIME = 600


@dataclass(frozen=True)
class Scheme:
    name: str
    quantum_safe: bool
    public_key: int
    signature: int


SCHEMES = {
    "ecdsa": Scheme("ECDSA (secp256k1)", False, 33, 72),
    "schnorr": Scheme("Schnorr (BIP-340)", False, 32, 64),
    "ml-dsa-44": Scheme("ML-DSA-44", True, 1312, 2420),
    "ml-dsa-65": Scheme("ML-DSA-65", True, 1952, 3309),
    "slh-dsa-128s": Scheme("SLH-DSA-128s", True, 32, 7856),
    "fn-dsa-512": Scheme("FN-DSA-512", True, 897, 666),
}

EXPOSURE = {
    "p2pkh_unspent": ("PROTECTED (for now)", "only HASH160(pubkey) is on chain, Shor has nothing to attack"),
    "p2pk": ("EXPOSED", "the public key is in the output script itself (many early mining rewards)"),
    "reused_address": ("EXPOSED", "the public key was revealed when the address was spent from before"),
    "mempool_transaction": ("EXPOSED (briefly)", "the public key is public until the transaction is mined"),
    "ethereum_any_active": ("EXPOSED", "ecrecover gives the public key from any signed transaction"),
}


def tx_size(name):
    s = SCHEMES[name]
    return TX_OVERHEAD + s.public_key + s.signature


def size_multiplier(name):
    return tx_size(name) / tx_size("ecdsa")


def throughput_tps(name):
    return BLOCK_SIZE / tx_size(name) / BLOCK_TIME


def comparison_table():
    lines = [f"{'Scheme':<20}{'PQ':<5}{'pk (B)':>8}{'sig (B)':>9}{'tx (B)':>8}{'x ECDSA':>9}{'tps':>7}"]
    for name, s in SCHEMES.items():
        lines.append(
            f"{s.name:<20}{'yes' if s.quantum_safe else 'no':<5}{s.public_key:>8}{s.signature:>9}"
            f"{tx_size(name):>8}{size_multiplier(name):>8.1f}x{throughput_tps(name):>7.2f}"
        )
    return "\n".join(lines)


def exposure_report():
    lines = ["Quantum exposure of coins (Shor needs the public key):"]
    for kind, (status, why) in EXPOSURE.items():
        lines.append(f"  {kind:<22} {status:<22} {why}")
    lines.append("")
    lines.append("Harvest Now, Decrypt Later: everything on chain is permanent, so public keys")
    lines.append("published today can be broken whenever a quantum computer arrives.")
    return "\n".join(lines)
