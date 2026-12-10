import base64
import html
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"

name = sys.argv[1] if len(sys.argv) > 1 else "Name"
repo = sys.argv[2] if len(sys.argv) > 2 else "https://github.com/..."


def box(f):
    p = RES / f
    text = p.read_text().strip() if p.exists() else "(missing - run the demo first)"
    return "<pre>" + html.escape(text) + "</pre>"


tests = (RES / "tests.txt").read_text().strip().splitlines() if (RES / "tests.txt").exists() else ["(missing)"]
plot = RES / "timing.png"
img = f'<img src="data:image/png;base64,{base64.b64encode(plot.read_bytes()).decode()}">' if plot.exists() else "(missing)"

page = f"""<!doctype html><html><head><meta charset="utf-8"><title>Lab 02</title>
<style>
body{{font-family:Helvetica,Arial,sans-serif;max-width:820px;margin:20px auto;line-height:1.45;font-size:13px;color:#111}}
h1{{font-size:20px}}h2{{font-size:16px;border-bottom:1px solid #888;margin-top:26px}}h3{{font-size:14px}}
pre{{background:#f2f2f2;padding:8px;font-size:9.5px;white-space:pre-wrap;word-break:break-all;border:1px solid #ddd}}
table{{border-collapse:collapse;font-size:12px}}td,th{{border:1px solid #999;padding:3px 7px}}
img{{width:100%}}code{{font-size:12px}}
</style></head><body>

<h1>Lab 02 - Elliptic curves, ECDSA, HD wallets and post-quantum cost</h1>
<p>{html.escape(name)}<br>Repository: {html.escape(repo)}</p>
<p>Everything is my own implementation in the <code>crypto_lab</code> package (curve.py, ecdsa.py, hdwallet.py,
address.py, pqc.py). Only pycryptodome is used, for Keccak-256 and RIPEMD-160; SHA-256, SHA-512, HMAC and
PBKDF2 come from the Python standard library. The 64 tests of the course specification
(<code>tests/test_crypto.py</code>, unchanged) pass, plus 16 extra tests of my own.</p>

<h2>1. Part A - Curve arithmetic</h2>
{box("curve.txt")}
<p>2G has x = 0xc6047f94...709ee5, which is the published secp256k1 value, so point doubling (with division done
as modular inversion, <code>inverse_mod(a) = a^(p-2) mod p</code>) is correct.</p>
<p><b>Why n&middot;G = O must hold.</b> The points that can be reached from G by adding G to itself form a cyclic
group, and n is the size (order) of that group. Adding G to itself n times goes all the way around the cycle and
comes back to the identity element O (the point at infinity). That is why (n-1)&middot;G is exactly -G and
(n-1)&middot;G + G = O. It also means that scalars only matter modulo n: k&middot;G = (k mod n)&middot;G, so private
keys and nonces live in Z<sub>n</sub>.</p>
<p><b>If the order were wrong by one.</b> ECDSA does all its scalar arithmetic modulo n: the nonce inverse
k<sup>-1</sup>, s = k<sup>-1</sup>(z + r&middot;d), and the verifier's u<sub>1</sub> = z/s and u<sub>2</sub> = r/s.
With n+1 or n-1 instead of n, these inverses are computed in the wrong ring, so u<sub>1</sub>G + u<sub>2</sub>Q is not
the point R any more and correct signatures would stop verifying. Range checks would also be wrong: a key or nonce
equal to n would be accepted although n&middot;G = O, i.e. it is not a valid key.</p>

<h2>2. Part B - ECDSA and the nonce</h2>
{box("ecdsa.txt")}
<p>The recovered private key is exactly the original key
<code>0xc0ffee00badc0de1234567890abcdef1122334455667788990aabbccddeeff00</code>. The attack only needs two signatures
with the same r and the two messages: k = (z<sub>1</sub> - z<sub>2</sub>) / (s<sub>1</sub> - s<sub>2</sub>) and
d = (s<sub>1</sub>k - z<sub>1</sub>) / r (mod n). Because of low-s normalisation, either signature may have had its
s replaced by n - s (which corresponds to using -k), so my function tries all four sign combinations and keeps
the d whose public key verifies both signatures. It works for all four cases (tested).</p>
<p><b>Why RFC 6979 fixes it.</b> The nonce is computed as k = HMAC-DRBG(d, z): it is derived from the private key
and the message hash. (1) A different message gives a different k, so under one key r never repeats and the
two-signature equation above cannot be built. (2) Computing k requires d, so an attacker who does not know the
private key cannot compute or predict k. Being deterministic only removes the dependence on a random number
generator (the cause of the PS3 and Android wallet failures); it does not make k public. A side effect is that
signatures are reproducible, which makes them testable.</p>
<p>Low-s: (r, s) and (r, n-s) both verify, because R and -R have the same x-coordinate. Bitcoin policy and EIP-2
only allow s &le; n/2, so my <code>sign()</code> flips high s values and also flips the recovery id. Public key
recovery with the recovery id gives back the signer's key, which is why Ethereum transactions do not carry the
public key.</p>

<h2>3. Part C - HD wallets</h2>
{box("wallet.txt")}
<p>The seed and the three addresses of m/44'/60'/0'/0/0..2 are the published values for the
"abandon ... about" test mnemonic (same as MetaMask). The passphrases 'correct horse' and 'correct horse '
(one trailing space) give completely unrelated addresses: the passphrase goes into the PBKDF2 salt, so there is no
"wrong" passphrase, every passphrase opens a different valid wallet.</p>
<p><b>Parent key recovery.</b> For a non-hardened child, I<sub>L</sub> = HMAC-SHA512(c, serP(K<sub>par</sub>) || i)
and child = (I<sub>L</sub> + parent) mod n. The chain code c and the public key K<sub>par</sub> are both inside the
xpub, so anyone with the xpub can compute I<sub>L</sub>, and with one leaked child private key gets
parent = (child - I<sub>L</sub>) mod n. With the parent key the attacker can derive every other child of the branch.
The output shows the recovered parent equals the real one.</p>
<p><b>Why it fails for a hardened child.</b> For a hardened index, I<sub>L</sub> = HMAC-SHA512(c, 0x00 || k<sub>par</sub> || i):
the input is the parent <i>private</i> key, which is exactly what the attacker is trying to find, so I<sub>L</sub>
cannot be computed from the xpub. My function refuses (ValueError "hardened children are immune"), and a test
asserts this. Also, hardened children cannot be derived from an xpub at all. This is why BIP-44 hardens purpose,
coin_type and account.</p>
<p><b>Real scenario.</b> A merchant or an exchange publishes an account xpub so a server can generate a new receiving
address for every payment (watch-only wallet). If one private key of a hot-wallet child address leaks, together
with the public xpub it gives the account private key and all funds of that account.</p>

<h2>4. Part D - Post-quantum cost</h2>
{box("pqc.txt")}
<p>Table assumptions: single-input, single-output transaction (110 bytes without the key and signature), 1 MB block
every 10 minutes. Even the smallest post-quantum scheme (FN-DSA-512) makes transactions 7.8 times bigger, and
ML-DSA-44 cuts throughput from 7.75 to 0.43 tps.</p>
<p><b>Fifteen-year asset: decide now or later?</b> Now. The argument does not depend on when a quantum computer will
exist. A blockchain is a permanent public record, so every public key that is published today (P2PK outputs, reused
addresses, every Ethereum account that has sent a transaction) can be collected today and broken later, whenever the
hardware arrives (harvest now, decrypt later). The asset has to stay safe for 15 years, and moving a whole ecosystem
to new signatures (standards, wallets, a soft fork, users moving their coins) itself takes many years. If
"secure lifetime + migration time" is longer than the time until a capable quantum computer, the asset is already
at risk, so the decision is already due and is arguably late.</p>

<h2>5. Implementation risk</h2>
<p>An ECDSA implementation can be mathematically correct, produce signatures that verify, and still leak the
private key. Three ways:</p>
<p><b>1. Nonce reuse or a weak/biased nonce.</b> If the same k is used twice, d follows from two signatures (Part B).
If k comes from a bad RNG or a few bits of k are known or biased, lattice attacks recover d from a few hundred
signatures. Mitigation: RFC 6979 deterministic nonces. In my code <code>ecdsa.sign()</code> has a
<code>nonce=</code> parameter (needed for the demo); a caller who passes a fixed or random value bypasses RFC 6979.</p>
<p><b>2. Timing / power side channels.</b> My <code>curve.scalar_mul()</code> does an addition only when the bit of
k is 1, so the run time depends on the Hamming weight of the secret scalar - I measured a correlation of r = 0.85
(bonus E4). An attacker who can time or watch power use of many operations learns bits of k or d. Mitigation:
a constant-time ladder. My <code>scalar_mul_ladder()</code> removes the main branch, but it is still not really
constant time in Python: big-integer arithmetic, <code>add()</code> checking for the point at infinity, and
<code>inverse_mod()</code> (<code>pow</code>) all take data-dependent time.</p>
<p><b>3. Fault attacks.</b> If a glitch (voltage, laser, bit flip) corrupts the computation of R or s, the faulty
signature together with a correct one can reveal d. Mitigation: verify every signature with the public key before
releasing it. My <code>sign()</code> does not do this check.</p>
<p>My own code therefore has the timing channel (scalar_mul, and to a smaller degree the ladder and inverse_mod), and
it does not protect against faults. It is a teaching implementation and must not be used for real keys.</p>

<h2>6. Tests</h2>
<pre>{html.escape(chr(10).join(tests[-12:]))}</pre>
<p>80 passed: all 64 tests of the course specification and 16 of my own (ladder on 20 random scalars, doubling a
point with y = 0, compressed G, off-curve uncompressed key, nonce reuse in all four low-s combinations, related
nonce attack, BIP-32 test vector 1).</p>

<h2>Bonus E1 - Related-nonce attack (k<sub>2</sub> = k<sub>1</sub> + &delta;)</h2>
<p>s<sub>1</sub>k<sub>1</sub> = z<sub>1</sub> + r<sub>1</sub>d and s<sub>2</sub>(k<sub>1</sub> + &delta;) = z<sub>2</sub> + r<sub>2</sub>d.
From the first, k<sub>1</sub> = (z<sub>1</sub> + r<sub>1</sub>d)/s<sub>1</sub>. Put it into the second and multiply by s<sub>1</sub>:
s<sub>2</sub>z<sub>1</sub> + s<sub>2</sub>r<sub>1</sub>d + s<sub>1</sub>s<sub>2</sub>&delta; = s<sub>1</sub>z<sub>2</sub> + s<sub>1</sub>r<sub>2</sub>d, so</p>
<p style="text-align:center"><b>d = (s<sub>1</sub>z<sub>2</sub> - s<sub>2</sub>z<sub>1</sub> - s<sub>1</sub>s<sub>2</sub>&delta;) / (s<sub>2</sub>r<sub>1</sub> - s<sub>1</sub>r<sub>2</sub>) mod n</b></p>
<p>Implemented as <code>ecdsa.recover_private_key_from_related_nonces()</code>; like the reuse attack it tries the four
low-s sign combinations and keeps the d that verifies both signatures. It recovers d exactly for &delta; = 1 (see the
Part B output) and for a random known &delta; (test_related_nonce_attack). Here r<sub>1</sub> &ne; r<sub>2</sub>, so
a scanner that only looks for repeated r values would not notice anything.</p>

<h2>Bonus E2 - BIP-32 extended key serialisation</h2>
<p><code>hdwallet.export_key()</code> / <code>import_key()</code> implement Base58Check xprv/xpub (version, depth,
parent fingerprint = HASH160(parent pubkey)[:4], child index, chain code, key). For BIP-32 test vector 1
(seed 000102030405060708090a0b0c0d0e0f) the xprv and xpub of m, m/0' and m/0'/1 reproduce the published strings
exactly, and import(export(key)) round-trips (test_bip32_vector_1, 3 cases).</p>

<h2>Bonus E4 - Measuring the timing leak</h2>
{img}
{box("timing.txt")}
<p>300 scalars with Hamming weight spread evenly from 8 to 248, each timed 3 times (minimum taken). Double-and-Add
shows a strong linear relation (r = 0.85): every 1-bit costs one extra point addition. The ladder does one addition
and one doubling for every bit, so its time does not follow the Hamming weight (r = -0.19). With uniformly random
scalars the Hamming weight is always close to 128 (here 109-152), so the differences are small compared with the
noise and the correlation drops to about 0.2 - which is why the leak is easy to miss with random keys.</p>
<p>From the first plot an attacker learns the Hamming weight of the secret scalar from the time; with finer
measurements (per-iteration timing or power traces) he can read the bits one by one. Python can only show the
leak, not remove it: integer multiplication and modular reduction on big ints, <code>pow</code> in the inverse, and
the infinity checks all take data-dependent time even inside the ladder.</p>
</body></html>"""

(ROOT / "report.html").write_text(page)
print("report.html created")
