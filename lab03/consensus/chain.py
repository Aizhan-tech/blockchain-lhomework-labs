import hashlib
import time
from dataclasses import dataclass

MAX_TARGET = 2**256 - 1
GENESIS_TARGET = MAX_TARGET >> 16


def target_from_difficulty(difficulty):
    return int(GENESIS_TARGET / difficulty)


@dataclass(frozen=True)
class Transaction:
    sender: str
    recipient: str
    amount: int
    nonce: int
    fee: int = 0

    @property
    def id(self):
        text = f"{self.sender}|{self.recipient}|{self.amount}|{self.nonce}|{self.fee}"
        return hashlib.sha256(text.encode()).hexdigest()


class State:
    def __init__(self, balances=None):
        self.balances = dict(balances or {})
        self.nonces = {}

    def balance_of(self, who):
        return self.balances.get(who, 0)

    def nonce_of(self, who):
        return self.nonces.get(who, 0)

    def validate(self, tx):
        if tx.amount <= 0 or tx.fee < 0:
            return "bad amount"
        if tx.nonce != self.nonce_of(tx.sender):
            return "bad nonce"
        if self.balance_of(tx.sender) < tx.amount + tx.fee:
            return "insufficient balance"
        return None

    def apply(self, tx):
        error = self.validate(tx)
        if error:
            raise ValueError(error)
        self.balances[tx.sender] = self.balance_of(tx.sender) - tx.amount - tx.fee
        self.balances[tx.recipient] = self.balance_of(tx.recipient) + tx.amount
        self.nonces[tx.sender] = self.nonce_of(tx.sender) + 1

    def credit(self, who, amount):
        self.balances[who] = self.balance_of(who) + amount

    def copy(self):
        s = State(self.balances)
        s.nonces = dict(self.nonces)
        return s


@dataclass(frozen=True)
class Block:
    height: int
    prev_hash: str
    timestamp: float
    txs: tuple = ()
    difficulty: float = 1
    nonce: int = 0
    miner: str = ""

    def header_prefix(self):
        tx_ids = ",".join(tx.id for tx in self.txs)
        tx_root = hashlib.sha256(tx_ids.encode()).hexdigest()
        text = f"{self.height}|{self.prev_hash}|{self.timestamp}|{tx_root}|{self.difficulty}|{self.miner}|"
        return text.encode()

    def hash_with_nonce(self, nonce, prefix=None):
        prefix = prefix or self.header_prefix()
        return hashlib.sha256(prefix + str(nonce).encode()).digest()

    @property
    def hash(self):
        return self.hash_with_nonce(self.nonce).hex()

    @property
    def target(self):
        return target_from_difficulty(self.difficulty)

    @property
    def work(self):
        return self.difficulty

    def is_valid_pow(self):
        return int.from_bytes(self.hash_with_nonce(self.nonce), "big") <= self.target

    def with_nonce(self, nonce):
        return Block(self.height, self.prev_hash, self.timestamp, self.txs, self.difficulty, nonce, self.miner)


def genesis_block():
    return Block(0, "00" * 32, 0.0, miner="genesis")


@dataclass
class Entry:
    block: Block
    total_work: float


class Chain:
    def __init__(self):
        g = genesis_block()
        self.genesis_hash = g.hash
        self.entries = {g.hash: Entry(g, 0)}
        self.tip_hash = g.hash
        self.reorg_count = 0
        self.reorg_depths = []

    def has(self, block_hash):
        return block_hash in self.entries

    @property
    def tip(self):
        return self.entries[self.tip_hash].block

    @property
    def height(self):
        return self.tip.height

    def add_block(self, block, check_pow=True):
        if block.hash in self.entries:
            return False
        if block.prev_hash not in self.entries:
            raise KeyError("unknown parent " + block.prev_hash)
        if check_pow and not block.is_valid_pow():
            raise ValueError("invalid proof of work")
        parent = self.entries[block.prev_hash]
        if block.height != parent.block.height + 1:
            raise ValueError("wrong height")
        entry = Entry(block, parent.total_work + block.work)
        self.entries[block.hash] = entry

        if entry.total_work > self.entries[self.tip_hash].total_work:
            old_tip = self.tip_hash
            self.tip_hash = block.hash
            if block.prev_hash != old_tip:
                depth = self.rollback_depth(old_tip, block.hash)
                if depth > 0:
                    self.reorg_count += 1
                    self.reorg_depths.append(depth)
            return True
        return False

    def ancestors(self, block_hash):
        result = []
        while True:
            result.append(block_hash)
            b = self.entries[block_hash].block
            if b.height == 0:
                return result
            block_hash = b.prev_hash

    def rollback_depth(self, old_tip, new_tip):
        new_branch = set(self.ancestors(new_tip))
        depth = 0
        for h in self.ancestors(old_tip):
            if h in new_branch:
                return depth
            depth += 1
        return depth

    def canonical(self):
        hashes = list(reversed(self.ancestors(self.tip_hash)))
        return [self.entries[h].block for h in hashes]

    def canonical_tx_ids(self):
        return {tx.id for b in self.canonical() for tx in b.txs}

    def replay_state(self, initial_balances, reward=0):
        state = State(initial_balances)
        for b in self.canonical()[1:]:
            for tx in b.txs:
                state.apply(tx)
                if tx.fee:
                    state.credit(b.miner, tx.fee)
            if reward:
                state.credit(b.miner, reward)
        return state


def make_block(chain, txs=(), miner="", timestamp=None, difficulty=1):
    if timestamp is None:
        timestamp = time.time()
    return Block(chain.height + 1, chain.tip_hash, timestamp, tuple(txs), difficulty, 0, miner)
