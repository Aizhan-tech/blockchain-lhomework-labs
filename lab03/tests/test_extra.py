import multiprocessing as mp

from consensus.chain import Block, Chain, Transaction, make_block
from consensus.cli import leak_trace, slash_loss
from consensus.network import Node, Network
from consensus.pow import mine_parallel, retarget


def test_retarget_table_values():
    assert retarget(1000, 300, 600) == 2000
    assert retarget(1000, 1200, 600) == 500
    assert retarget(1000, 6, 600) == 4000
    assert retarget(1000, 60000, 600) == 250


def test_parallel_miner_finds_valid_block_and_workers_exit():
    block = mine_parallel(make_block(Chain(), miner="m", timestamp=1.0), workers=2)
    assert block.is_valid_pow()
    assert mp.active_children() == []


def test_loss_table():
    losses = {k: round(32 - slash_loss(k)[1], 2) for k in (1, 5, 10, 20, 30)}
    assert losses == {1: 2.41, 5: 8.06, 10: 15.15, 20: 29.43, 30: 32.0}


def test_inactivity_leak_recovers_finality():
    rows = leak_trace(100, verbose=False)
    justified = [r[0] for r in rows if r[3] is not None]
    finalized = [r[0] for r in rows if r[4] is not None]
    assert 78 <= justified[0] <= 84
    assert finalized[0] == justified[0] + 1


def test_orphaned_transactions_return_to_mempool():
    node = Node("n", Network(), {"alice": 10})
    tx = Transaction("alice", "bob", 1, nonce=0)
    node.known_txs[tx.id] = tx
    a1 = make_block(node.chain, txs=(tx,), miner="a", timestamp=1.0)
    node.add_block(a1)
    assert tx.id not in node.mempool
    b1 = Block(1, node.chain.genesis_hash, 2.0, miner="b")
    b2 = Block(2, b1.hash, 3.0, miner="b")
    node.add_block(b1)
    node.add_block(b2)
    assert node.chain.tip_hash == b2.hash
    assert node.chain.has(a1.hash)
    assert tx.id in node.mempool
