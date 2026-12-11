import asyncio
import contextlib
import io
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from consensus.cli import _run_gossip, leak_trace, pos_demo, pow_demo, slash_loss
from consensus.pow import simulate_mining

part = sys.argv[1] if len(sys.argv) > 1 else "all"


def save(name, text):
    with open(f"results/{name}", "w") as f:
        f.write(text)
    print(text)


if part in ("all", "pow"):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        stats = pow_demo(blocks=150, workers=1)
    save("pow.txt", buf.getvalue())
    plt.figure(figsize=(7, 4))
    plt.hist(stats.intervals, bins=20, edgecolor="black")
    plt.xlabel("block interval (s)")
    plt.ylabel("number of blocks")
    plt.title("Block intervals, 150 blocks, 1 worker")
    plt.tight_layout()
    plt.savefig("results/intervals.png", dpi=110)

if part in ("all", "difficulty"):
    chain, stats = simulate_mining(blocks=120, workers=1, target_seconds=0.1)
    save("difficulty.txt", "difficulty per window: " + str(stats.difficulties) + "\n")
    plt.figure(figsize=(7, 4))
    plt.plot(range(1, len(stats.difficulties) + 1), stats.difficulties, marker="o")
    plt.xlabel("retarget window (10 blocks each)")
    plt.ylabel("difficulty")
    plt.title("Difficulty across 12 windows (target 0.1 s per block)")
    plt.tight_layout()
    plt.savefig("results/difficulty.png", dpi=110)

if part in ("all", "pos"):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        pos_demo()
    save("pos.txt", buf.getvalue())

    counts = [1, 5, 10, 20, 30]
    losses = [32 - slash_loss(k)[1] for k in counts]
    save("loss_table.txt", "offenders  loss (ETH)\n" + "\n".join(f"{k:9d}  {l:9.2f}" for k, l in zip(counts, losses)) + "\n")
    xs = list(range(1, 41))
    ys = [32 - slash_loss(k)[1] for k in xs]
    plt.figure(figsize=(7, 4))
    plt.plot(xs, ys, marker=".")
    plt.scatter(counts, losses, color="red", zorder=3, label="table values")
    plt.axvline(64 / 3, color="gray", linestyle="--", label="1/3 of validators")
    plt.xlabel("validators slashed at the same time (of 64)")
    plt.ylabel("loss per validator (ETH)")
    plt.title("Correlated slashing penalty")
    plt.legend()
    plt.tight_layout()
    plt.savefig("results/slashing.png", dpi=110)

    rows = leak_trace(100, verbose=False)
    lines = []
    for epoch, share, absent, j, f in rows:
        if epoch in (1, 4, 5, 10, 20, 30, 40, 50, 60, 70, 80) or j or f:
            lines.append(f"epoch {epoch:3d}: voting share {100 * share:5.1f}%  absent balance {absent:6.2f} ETH  "
                         f"justified {j.epoch if j else '-'}  finalized {f.epoch if f else '-'}")
            if f:
                break
    save("leak.txt", "\n".join(lines) + "\n")
    plt.figure(figsize=(7, 4))
    plt.plot([r[0] for r in rows], [100 * r[1] for r in rows])
    plt.axhline(200 / 3, color="red", linestyle="--", label="2/3 threshold")
    plt.xlabel("epoch")
    plt.ylabel("voting share (%)")
    plt.title("Inactivity leak: 24 of 64 validators online")
    plt.legend()
    plt.tight_layout()
    plt.savefig("results/leak.png", dpi=110)

if part in ("all", "gossip"):
    for seed in (1, 2, 3):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            print(f"--- 12 nodes, seed {seed} ---")
            asyncio.run(_run_gossip(12, mean_block_time=0.25, seed=seed))
        save(f"gossip_seed{seed}.txt", buf.getvalue())
