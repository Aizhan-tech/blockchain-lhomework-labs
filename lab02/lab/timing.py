import random
import statistics
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from crypto_lab.curve import G, N, scalar_mul, scalar_mul_ladder


def scalar_with_weight(w):
    bits = random.sample(range(255), w - 1)
    k = 1 << 255
    for b in bits:
        k |= 1 << b
    return k % N


def measure(f, k, repeats=3):
    best = None
    for _ in range(repeats):
        t = time.perf_counter()
        f(k, G)
        t = time.perf_counter() - t
        best = t if best is None else min(best, t)
    return best


def pearson(xs, ys):
    return statistics.correlation(xs, ys)


random.seed(1)
weights = [8 + (240 * i) // 299 for i in range(300)]
scalars = [scalar_with_weight(w) for w in weights]
hw = [bin(k).count("1") for k in scalars]

t_da = [measure(scalar_mul, k) * 1000 for k in scalars]
t_ld = [measure(scalar_mul_ladder, k) * 1000 for k in scalars]

rand_scalars = [random.randrange(1, N) for _ in range(300)]
rand_hw = [bin(k).count("1") for k in rand_scalars]
rand_da = [measure(scalar_mul, k) * 1000 for k in rand_scalars]

r_da = pearson(hw, t_da)
r_ld = pearson(hw, t_ld)
r_rand = pearson(rand_hw, rand_da)

fig, ax = plt.subplots(1, 2, figsize=(11, 4))
ax[0].scatter(hw, t_da, s=8)
ax[0].set_title(f"Double-and-Add  (r = {r_da:.2f})")
ax[1].scatter(hw, t_ld, s=8, color="tab:orange")
ax[1].set_title(f"Montgomery ladder  (r = {r_ld:.2f})")
for a in ax:
    a.set_xlabel("Hamming weight of k")
    a.set_ylabel("time (ms)")
fig.tight_layout()
fig.savefig("results/timing.png", dpi=120)

with open("results/timing.txt", "w") as f:
    f.write(f"scalars: 300, Hamming weight 8..248\n")
    f.write(f"Pearson r, double-and-add : {r_da:.3f}\n")
    f.write(f"Pearson r, ladder         : {r_ld:.3f}\n")
    f.write(f"Pearson r, double-and-add, uniformly random scalars (HW {min(rand_hw)}..{max(rand_hw)}): {r_rand:.3f}\n")
print(open("results/timing.txt").read())
