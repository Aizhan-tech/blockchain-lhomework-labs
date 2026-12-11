import argparse
import asyncio
import random
from dataclasses import dataclass

from .chain import Transaction
from .network import build_network
from .pos import Attestation, BeaconState, Checkpoint, honest_attestations
from .pow import retarget, simulate_mining


def pow_demo(blocks=20, workers=1):
    print("=== Part A: Proof of Work ===")
    print("retarget(1000, 300, 600)   =", f"{retarget(1000, 300, 600):g}")
    print("retarget(1000, 1200, 600)  =", f"{retarget(1000, 1200, 600):g}")
    print("retarget(1000, 6, 600)     =", f"{retarget(1000, 6, 600):g}", "(clamped)")
    print("retarget(1000, 60000, 600) =", f"{retarget(1000, 60000, 600):g}", "(clamped)")
    print()
    print(f"mining {blocks} blocks with {workers} worker(s), fixed difficulty 1 ...")
    chain, stats = simulate_mining(blocks=blocks, workers=workers, adjust=False)
    s = stats.summary()
    print(f"height {chain.height}, all blocks valid: {all(b.is_valid_pow() for b in chain.canonical()[1:])}")
    print(f"mean   interval {s['mean']:.3f}s")
    print(f"median interval {s['median']:.3f}s")
    print(f"stdev           {s['stdev']:.3f}s")
    print(f"min / max       {s['min']:.3f}s / {s['max']:.3f}s")
    print(f"median / mean = {s['median/mean']:.3f}   (exponential: 0.693)")
    print(f"stdev  / mean = {s['stdev/mean']:.3f}   (exponential: 1.000)")
    print()
    return stats


def scenario_finality():
    print("--- Scenario 1: finality ---")
    state = BeaconState(validator_count=64)
    source = state.genesis_checkpoint
    for epoch in (1, 2, 3):
        target = Checkpoint(epoch, f"root-{epoch}")
        state.attest_many(honest_attestations(state, source, target))
        r = state.process_epoch(epoch)
        print(f"epoch {epoch}: justified {r['justified']}  finalized {r['finalized']}")
        source = target


def slash_loss(offenders, validators=64):
    state = BeaconState(validator_count=validators)
    g = state.genesis_checkpoint
    a = Checkpoint(1, "chain-A")
    b = Checkpoint(1, "chain-B")
    state.attest_many(honest_attestations(state, g, a))
    state.attest_many(honest_attestations(state, g, b, validators=list(range(offenders))))
    before = state.validators[0].balance
    state.process_epoch(1)
    return before, state.validators[0].balance


def scenario_lone_equivocator():
    print("--- Scenario 2: lone equivocator ---")
    before, after = slash_loss(1)
    print(f"validator 0: {before:.4f} -> {after:.4f} ETH, loss {before - after:.4f} ETH")


def scenario_coordinated():
    print("--- Scenario 3: 20 validators equivocate together ---")
    before, after = slash_loss(20)
    print(f"each offender: {before:.4f} -> {after:.4f} ETH, loss {before - after:.4f} ETH")


def scenario_surround():
    print("--- Scenario 4: surround vote ---")
    state = BeaconState(validator_count=16)
    state.attest(Attestation(5, Checkpoint(0, "genesis"), Checkpoint(6, "far")))
    state.attest(Attestation(5, Checkpoint(2, "b"), Checkpoint(4, "near")))
    state.process_epoch(6)
    rec = state.slashings[0]
    print(f"validator 5 slashed : {state.validators[5].slashed}, rule : {rec.rule}")


def leak_trace(epochs=11, present=24, validators=64, verbose=True):
    state = BeaconState(validator_count=validators)
    rows = []
    for epoch in range(1, epochs + 1):
        target = Checkpoint(epoch, f"root-{epoch}")
        state.attest_many(honest_attestations(state, state.current_justified, target, validators=list(range(present))))
        r = state.process_epoch(epoch)
        absent = state.validators[-1].balance
        rows.append((epoch, r["participation"], absent, r["justified"], r["finalized"]))
        if verbose:
            print(f"epoch {epoch:3d}: voting share {100 * r['participation']:5.1f}%  absent balance {absent:6.3f}  "
                  f"justified {r['justified'].epoch if r['justified'] else '-'}  "
                  f"finalized {r['finalized'].epoch if r['finalized'] else '-'}")
    return rows


def pos_demo():
    print("=== Part B: Proof of Stake (Casper FFG) ===")
    scenario_finality()
    scenario_lone_equivocator()
    scenario_coordinated()
    scenario_surround()
    print("--- Scenario 5: inactivity leak (24 of 64 validators online) ---")
    leak_trace(11)
    print()


@dataclass
class GossipResult:
    nodes: dict
    network: object


async def _run_gossip(node_count=8, mean_block_time=0.25, seed=0, phase=2.0, split=3.0, verbose=True):
    balances = {f"user{i}": 100 for i in range(1000)}
    network, nodes = build_network(node_count, latency=0.02, seed=seed, initial_balances=balances)
    rng = random.Random(seed)
    tasks = [asyncio.create_task(n.run()) for n in nodes.values()]
    names = list(nodes)
    tx_counter = [0]

    async def announcer():
        while True:
            await asyncio.sleep(0.1)
            for n in nodes.values():
                await n.announce_head()

    async def tx_source():
        while True:
            await asyncio.sleep(0.05)
            i = tx_counter[0]
            tx_counter[0] += 1
            tx = Transaction(f"user{i}", "shop", 1, nonce=0)
            await nodes[rng.choice(names)].submit_transaction(tx)

    def report(label):
        tips = {n.tip_hash for n in nodes.values()}
        heights = sorted({n.height for n in nodes.values()})
        if verbose:
            print(f"{label:<22} distinct tips={len(tips)} heights={heights} converged={len(tips) == 1}")

    tasks.append(asyncio.create_task(announcer()))
    tasks.append(asyncio.create_task(tx_source()))
    miners = [asyncio.create_task(n.mine_forever(mean_block_time * node_count, random.Random(seed * 100 + i)))
              for i, n in enumerate(nodes.values())]
    try:
        await asyncio.sleep(phase)
        report("phase 1 (connected)")
        half = node_count // 2
        a, b = set(names[:half]), set(names[half:])
        network.partition([a, b])
        if verbose:
            print(f"PARTITION A={sorted(a)} B={sorted(b)}")
        await asyncio.sleep(split)
        report("phase 2 (split)")
        network.heal()
        if verbose:
            print("HEAL")
        await asyncio.sleep(0.3)
        report("just after heal")
        await asyncio.sleep(phase)
        for m in miners:
            m.cancel()
        await asyncio.sleep(0.8)
        report("phase 3 (healed)")
        if verbose:
            total = sum(n.stats.reorgs for n in nodes.values())
            back = sum(n.stats.txs_returned_to_mempool for n in nodes.values())
            print(f"reorganisations observed across all nodes: {total}")
            print(f"transactions returned to mempools after reorgs: {back}")
            for name, n in nodes.items():
                print(f"  {name}: reorg depths {n.chain.reorg_depths}")
    finally:
        for m in miners:
            m.cancel()
        for n in nodes.values():
            n.stop()
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, *miners, return_exceptions=True)
    return GossipResult(nodes, network)


def gossip_demo(nodes=8, seed=0):
    print("=== Part C: gossip network and partition ===")
    asyncio.run(_run_gossip(nodes, seed=seed))
    print()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="consensus")
    parser.add_argument("part", nargs="?", default="all", choices=["all", "pow", "pos", "gossip"])
    parser.add_argument("--blocks", type=int, default=20)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--nodes", type=int, default=8)
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args(argv)
    if args.part in ("all", "pow"):
        pow_demo(args.blocks, args.workers)
    if args.part in ("all", "pos"):
        pos_demo()
    if args.part in ("all", "gossip"):
        gossip_demo(args.nodes, args.seed)
