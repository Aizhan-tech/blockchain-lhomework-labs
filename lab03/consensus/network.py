import asyncio
import random
from dataclasses import dataclass

from .chain import Chain, State, make_block

BLOCK_REWARD = 50


@dataclass
class Message:
    kind: str
    payload: object
    sender: str


@dataclass
class NodeStats:
    messages_received: int = 0
    duplicates_suppressed: int = 0
    blocks_accepted: int = 0
    blocks_mined: int = 0
    reorgs: int = 0
    txs_returned_to_mempool: int = 0


class Network:
    def __init__(self, latency=0.01, seed=0):
        self.latency = latency
        self.rng = random.Random(seed)
        self.nodes = {}
        self.groups = None

    def register(self, node):
        self.nodes[node.name] = node

    def partition(self, groups):
        self.groups = [set(g) for g in groups]

    def heal(self):
        self.groups = None

    def can_reach(self, a, b):
        if self.groups is None:
            return True
        return any(a in g and b in g for g in self.groups)

    async def send(self, sender, receiver, msg):
        if not self.can_reach(sender, receiver):
            return
        asyncio.get_running_loop().create_task(self._deliver(sender, receiver, msg))

    async def _deliver(self, sender, receiver, msg):
        await asyncio.sleep(self.latency * (0.5 + self.rng.random()))
        if self.can_reach(sender, receiver):
            await self.nodes[receiver].inbox.put(msg)


class Node:
    def __init__(self, name, network, initial_balances=None):
        self.name = name
        self.network = network
        self.peers = []
        self.chain = Chain()
        self.initial_balances = dict(initial_balances or {})
        self.inbox = asyncio.Queue()
        self.known_txs = {}
        self.mempool = {}
        self.seen = set()
        self.stats = NodeStats()
        self.running = False
        network.register(self)

    @property
    def tip_hash(self):
        return self.chain.tip_hash

    @property
    def height(self):
        return self.chain.height

    def tip_state(self):
        return self.chain.replay_state(self.initial_balances, BLOCK_REWARD)

    def pending_state(self):
        state = self.tip_state()
        for tx in sorted(self.mempool.values(), key=lambda t: (t.sender, t.nonce)):
            if state.validate(tx) is None:
                state.apply(tx)
        return state

    def refresh_mempool(self, old_included=None):
        included = self.chain.canonical_tx_ids()
        self.mempool = {i: tx for i, tx in self.known_txs.items() if i not in included}
        if old_included is not None:
            self.stats.txs_returned_to_mempool += len(old_included - included)

    async def broadcast(self, msg, exclude=None):
        if msg.kind == "block":
            self.seen.add(msg.payload.hash)
        if msg.kind == "tx":
            self.seen.add(msg.payload.id)
        out = Message(msg.kind, msg.payload, self.name)
        for peer in self.peers:
            if peer != exclude:
                await self.network.send(self.name, peer, out)

    async def submit_transaction(self, tx):
        if tx.id in self.known_txs:
            return False
        if self.pending_state().validate(tx) is not None:
            return False
        self.known_txs[tx.id] = tx
        self.mempool[tx.id] = tx
        await self.broadcast(Message("tx", tx, self.name))
        return True

    def add_block(self, block):
        old_included = self.chain.canonical_tx_ids()
        old_reorgs = self.chain.reorg_count
        self.chain.add_block(block, check_pow=False)
        self.stats.blocks_accepted += 1
        for tx in block.txs:
            self.known_txs[tx.id] = tx
        self.stats.reorgs = self.chain.reorg_count
        self.refresh_mempool(old_included if self.chain.reorg_count > old_reorgs else None)

    async def handle(self, msg):
        self.stats.messages_received += 1
        if msg.kind == "tx":
            tx = msg.payload
            if tx.id in self.seen:
                self.stats.duplicates_suppressed += 1
                return
            self.seen.add(tx.id)
            if self.pending_state().validate(tx) is None:
                self.known_txs[tx.id] = tx
                self.mempool[tx.id] = tx
                await self.broadcast(msg, exclude=msg.sender)

        elif msg.kind == "block":
            block = msg.payload
            if block.hash in self.seen or self.chain.has(block.hash):
                self.stats.duplicates_suppressed += 1
                return
            self.seen.add(block.hash)
            if not self.chain.has(block.prev_hash):
                await self.network.send(self.name, msg.sender, Message("get_chain", None, self.name))
                return
            self.add_block(block)
            await self.broadcast(msg, exclude=msg.sender)

        elif msg.kind == "head":
            if not self.chain.has(msg.payload):
                await self.network.send(self.name, msg.sender, Message("get_chain", None, self.name))

        elif msg.kind == "get_chain":
            blocks = self.chain.canonical()[1:]
            await self.network.send(self.name, msg.sender, Message("chain", blocks, self.name))

        elif msg.kind == "chain":
            for block in msg.payload:
                if not self.chain.has(block.hash) and self.chain.has(block.prev_hash):
                    self.seen.add(block.hash)
                    self.add_block(block)

    async def announce_head(self):
        for peer in self.peers:
            await self.network.send(self.name, peer, Message("head", self.tip_hash, self.name))

    async def mine_one(self, max_txs=10):
        state = self.tip_state()
        txs = []
        for tx in sorted(self.mempool.values(), key=lambda t: (t.sender, t.nonce)):
            if len(txs) < max_txs and state.validate(tx) is None:
                state.apply(tx)
                txs.append(tx)
        block = make_block(self.chain, txs=txs, miner=self.name)
        self.add_block(block)
        self.stats.blocks_mined += 1
        await self.broadcast(Message("block", block, self.name))
        return block

    async def mine_forever(self, mean_block_time, rng):
        while True:
            await asyncio.sleep(rng.expovariate(1 / mean_block_time))
            await self.mine_one()

    async def run(self):
        self.running = True
        while self.running:
            msg = await self.inbox.get()
            if msg is None:
                break
            await self.handle(msg)

    def stop(self):
        self.running = False
        self.inbox.put_nowait(None)


def build_network(node_count=8, latency=0.01, seed=0, initial_balances=None, extra_edges=None):
    network = Network(latency, seed)
    rng = random.Random(seed)
    names = [f"node{i}" for i in range(node_count)]
    nodes = {n: Node(n, network, initial_balances) for n in names}
    edges = set()
    for i in range(node_count):
        a, b = names[i], names[(i + 1) % node_count]
        if a != b:
            edges.add(tuple(sorted((a, b))))
    if extra_edges is None:
        extra_edges = node_count // 2
    for _ in range(extra_edges):
        a, b = rng.sample(names, 2)
        edges.add(tuple(sorted((a, b))))
    for a, b in edges:
        nodes[a].peers.append(b)
        nodes[b].peers.append(a)
    return network, nodes
