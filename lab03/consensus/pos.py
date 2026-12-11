from dataclasses import dataclass

MAX_EFFECTIVE_BALANCE = 32.0
INITIAL_PENALTY_QUOTIENT = 32
CORRELATION_MULTIPLIER = 3
INACTIVITY_GRACE_EPOCHS = 4
INACTIVITY_PENALTY_QUOTIENT = 64


@dataclass(frozen=True)
class Checkpoint:
    epoch: int
    root: str


@dataclass(frozen=True)
class Attestation:
    validator: int
    source: Checkpoint
    target: Checkpoint


@dataclass
class Validator:
    index: int
    balance: float = MAX_EFFECTIVE_BALANCE
    slashed: bool = False


@dataclass
class SlashingRecord:
    validator: int
    rule: str
    epoch: int
    penalty: float


def is_double_vote(a, b):
    return a.validator == b.validator and a.target.epoch == b.target.epoch and a.target != b.target


def is_surround_vote(a, b):
    return (
        a.validator == b.validator
        and a.source.epoch < b.source.epoch
        and b.target.epoch < a.target.epoch
    )


def find_violations(attestations):
    found = []
    for i, a in enumerate(attestations):
        for b in attestations[i + 1:]:
            if is_double_vote(a, b):
                found.append((a, b, "double_vote"))
            elif is_surround_vote(a, b) or is_surround_vote(b, a):
                found.append((a, b, "surround_vote"))
    return found


class BeaconState:
    def __init__(self, validator_count=64):
        self.validators = [Validator(i) for i in range(validator_count)]
        self.attestations = []
        self.genesis_checkpoint = Checkpoint(0, "genesis")
        self.justified = {self.genesis_checkpoint}
        self.current_justified = self.genesis_checkpoint
        self.finalized = self.genesis_checkpoint
        self.slashings = []

    @property
    def total_active_balance(self):
        return sum(v.balance for v in self.validators if not v.slashed)

    def supermajority_threshold(self):
        return self.total_active_balance * 2 / 3

    def attest(self, attestation):
        self.attestations.append(attestation)

    def attest_many(self, attestations):
        for a in attestations:
            self.attest(a)

    def process_epoch(self, epoch):
        slashed = self.process_slashings(epoch)
        justified, finalized = self.process_justification(epoch)
        leak = self.process_inactivity(epoch)
        return {
            "epoch": epoch,
            "justified": justified,
            "finalized": finalized,
            "slashed": slashed,
            "inactivity_leak": leak,
            "participation": self.participation(epoch),
        }

    def process_slashings(self, epoch):
        offenders = {}
        for a, b, rule in find_violations(self.attestations):
            v = self.validators[a.validator]
            if not v.slashed and a.validator not in offenders:
                offenders[a.validator] = rule
        if not offenders:
            return []

        before = {}
        for i in offenders:
            v = self.validators[i]
            before[i] = v.balance
            v.slashed = True
            v.balance -= v.balance / INITIAL_PENALTY_QUOTIENT

        slashed_stake = sum(self.validators[i].balance for i in offenders)
        total_stake = sum(v.balance for v in self.validators)
        factor = min(1.0, CORRELATION_MULTIPLIER * slashed_stake / total_stake)

        for i, rule in offenders.items():
            v = self.validators[i]
            v.balance -= v.balance * factor
            self.slashings.append(SlashingRecord(i, rule, epoch, before[i] - v.balance))
        return list(offenders)

    def votes_for_epoch(self, epoch):
        links = {}
        for a in self.attestations:
            v = self.validators[a.validator]
            if a.target.epoch != epoch or v.slashed:
                continue
            links.setdefault((a.source, a.target), set()).add(a.validator)
        return links

    def process_justification(self, epoch):
        justified = None
        finalized = None
        for (source, target), voters in self.votes_for_epoch(epoch).items():
            if source not in self.justified:
                continue
            stake = sum(self.validators[i].balance for i in voters)
            if 3 * stake > 2 * self.total_active_balance:
                justified = target
                self.justified.add(target)
                self.current_justified = target
                if source.epoch == target.epoch - 1 and source != self.finalized:
                    self.finalized = source
                    finalized = source
        return justified, finalized

    def voters(self, epoch):
        return {a.validator for a in self.attestations if a.target.epoch == epoch}

    def participation(self, epoch):
        voters = self.voters(epoch)
        stake = sum(v.balance for v in self.validators if not v.slashed and v.index in voters)
        return stake / self.total_active_balance

    def process_inactivity(self, epoch):
        if epoch - self.finalized.epoch <= INACTIVITY_GRACE_EPOCHS:
            return 0
        voters = self.voters(epoch)
        leaked = 0
        for v in self.validators:
            if v.slashed or v.index in voters:
                continue
            loss = v.balance / INACTIVITY_PENALTY_QUOTIENT
            v.balance -= loss
            leaked += loss
        return leaked


def honest_attestations(state, source, target, validators=None):
    if validators is None:
        validators = [v.index for v in state.validators if not v.slashed]
    return [Attestation(i, source, target) for i in validators]
