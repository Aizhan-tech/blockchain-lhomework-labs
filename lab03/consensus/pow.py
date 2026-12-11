import multiprocessing as mp
import statistics
import time

from .chain import Chain, target_from_difficulty, make_block

CHECK_EVERY = 5000


def difficulty_from_target(target):
    return target_from_difficulty(1) / target


def mine_range(block, start, stop, step, stop_flag=None):
    prefix = block.header_prefix()
    target = block.target
    for nonce in range(start, stop, step):
        if stop_flag is not None and nonce % CHECK_EVERY < step and stop_flag.is_set():
            return None
        if int.from_bytes(block.hash_with_nonce(nonce, prefix), "big") <= target:
            return nonce
    return None


def mine(block, max_nonce=2**32):
    nonce = mine_range(block, 0, max_nonce, 1)
    if nonce is None:
        raise RuntimeError("no nonce found")
    return block.with_nonce(nonce)


def _worker(block, start, step, found, results):
    nonce = mine_range(block, start, 2**32, step, found)
    if nonce is not None:
        found.set()
        results.put(nonce)


def mine_parallel(block, workers=2, timeout=120):
    ctx = mp.get_context("spawn")
    found = ctx.Event()
    results = ctx.Queue()
    procs = [ctx.Process(target=_worker, args=(block, i, workers, found, results)) for i in range(workers)]
    for p in procs:
        p.start()
    try:
        nonce = results.get(timeout=timeout)
    except Exception:
        raise RuntimeError("mining timed out")
    finally:
        found.set()
        for p in procs:
            p.join()
    return block.with_nonce(nonce)


def retarget(difficulty, actual, expected, clamp=4.0):
    new = difficulty * expected / max(actual, 1e-9)
    new = min(new, difficulty * clamp)
    new = max(new, difficulty / clamp)
    return max(new, 1)


def interval_stats(intervals):
    mean = statistics.mean(intervals)
    median = statistics.median(intervals)
    stdev = statistics.stdev(intervals)
    return {
        "count": len(intervals),
        "mean": mean,
        "median": median,
        "stdev": stdev,
        "min": min(intervals),
        "max": max(intervals),
        "median/mean": median / mean,
        "stdev/mean": stdev / mean,
    }


class MiningStats:
    def __init__(self):
        self.intervals = []
        self.difficulties = []

    def summary(self):
        return interval_stats(self.intervals)


def simulate_mining(blocks=20, workers=1, target_seconds=0.3, window=10, verbose=False, adjust=True):
    chain = Chain()
    stats = MiningStats()
    difficulty = 1
    window_start = time.perf_counter()
    last = window_start
    for i in range(blocks):
        block = make_block(chain, miner="miner", difficulty=difficulty)
        if workers == 1:
            block = mine(block)
        else:
            block = mine_parallel(block, workers)
        now = time.perf_counter()
        chain.add_block(block)
        stats.intervals.append(now - last)
        last = now
        if verbose:
            print(f"block {block.height:3d}  difficulty {difficulty:6.2f}  interval {stats.intervals[-1]:.3f}s")
        if adjust and (i + 1) % window == 0:
            stats.difficulties.append(round(difficulty, 3))
            difficulty = retarget(difficulty, now - window_start, window * target_seconds)
            window_start = now
    return chain, stats
