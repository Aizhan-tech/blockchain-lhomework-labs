import base64
import html
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"

name = sys.argv[1] if len(sys.argv) > 1 else "Name"
repo = sys.argv[2] if len(sys.argv) > 2 else "https://github.com/..."


def text(f):
    p = RES / f
    return p.read_text().strip() if p.exists() else "(missing)"


def box(f):
    return "<pre>" + html.escape(text(f)) + "</pre>"


def img(f):
    p = RES / f
    if not p.exists():
        return "(missing plot)"
    return f'<img src="data:image/png;base64,{base64.b64encode(p.read_bytes()).decode()}">'


tests = text("tests.txt").splitlines()[-1]

page = f"""<!doctype html><html><head><meta charset="utf-8"><title>Lab 03</title>
<style>
body{{font-family:Helvetica,Arial,sans-serif;max-width:820px;margin:20px auto;line-height:1.45;font-size:13px;color:#111}}
h1{{font-size:20px}}h2{{font-size:16px;border-bottom:1px solid #888;margin-top:26px}}
pre{{background:#f2f2f2;padding:8px;font-size:9.5px;white-space:pre-wrap;border:1px solid #ddd}}
table{{border-collapse:collapse;font-size:12px;margin:6px 0}}td,th{{border:1px solid #999;padding:3px 8px}}
img{{width:80%;display:block;margin:8px auto}}
</style></head><body>

<h1>Lab 03 - Consensus: Proof of Work, Proof of Stake and gossip networking</h1>
<p>{html.escape(name)}<br>Repository: {html.escape(repo)}</p>
<p>My implementation is in the <code>consensus</code> package: <code>chain.py</code> (accounts, blocks, heaviest-chain
fork choice), <code>pow.py</code> (mining, retarget, statistics), <code>pos.py</code> (Casper FFG, slashing, inactivity
leak) and <code>network.py</code> (asyncio gossip network). Only the Python standard library is used (matplotlib only
for the plots). Tests: <b>{html.escape(tests.strip("= "))}</b> - the 42 tests of the course specification unchanged,
plus 5 of my own.</p>

<h2>1. Part A - Proof of Work: block intervals</h2>
{box("pow.txt")}
{img("intervals.png")}
<p>I mined 150 blocks with one worker and fixed difficulty 1, so the intervals measure only hashing.
<b>median / mean = 0.649</b> (theory ln 2 = 0.693) and <b>stdev / mean = 1.077</b> (theory 1.0). The shortest
interval was almost 0 s and the longest 0.235 s, so they differ by more than an order of magnitude. The histogram is
strongly right-skewed: the first bar (shortest intervals) is the tallest and the bars get smaller to the right.
It is not a bell curve around the mean.</p>
<p><b>Why the median is below the mean.</b> Each hash is an independent try with success probability
target / 2<sup>256</sup>. So the number of tries until success is geometric, and the time is (almost) exponential.
Most blocks are found quickly, but a few take very long. These few long intervals pull the mean up, while the median
(the middle value) is not affected by them. For an exponential distribution the median is exactly ln 2 &asymp; 0.69 of
the mean.</p>
<p><b>Memorylessness and fairness.</b> Because every hash is independent, a miner who has already tried a million
hashes is not "closer" to the solution than one who just started. This makes mining a fair lottery: a miner with 10 %
of the hash rate wins about 10 % of the blocks. If the puzzle was not memoryless (for example, if work accumulated like
progress on a long task), then the biggest miner would always get there first and would win much more often than its
share of hash power, so small miners would almost never win.</p>
<p>The parallel miner (<code>mine_parallel</code>) uses processes with strided nonces (worker i tries i, i+W, i+2W,
...) and a shared Event to stop the others. It returns a valid block and all workers have exited (test). For the
statistics I used one worker because starting new processes takes longer than mining a block.</p>

<h2>2. Part A - Difficulty retargeting</h2>
<p>Retarget: new = old &times; expected / actual, clamped to [old/4, old&times;4] and never below 1. Checked:
retarget(1000, 300, 600) = 2000, retarget(1000, 1200, 600) = 500, retarget(1000, 6, 600) = 4000 (clamped),
retarget(1000, 60000, 600) = 250 (clamped).</p>
{box("difficulty.txt")}
{img("difficulty.png")}
<p>120 blocks, retarget every 10 blocks (12 windows). My miner is faster than the reference one, so I used a target of
0.1 s per block instead of 1.0 s to get the same range. The difficulty does not settle at one value; it goes up after
fast windows and down after slow windows and oscillates between about 1.5 and 4.</p>
<p>The reason is that each window estimates the hash rate from only 10 random (exponential) intervals. The relative
error of such an estimate is about 1/&radic;N: around 30 % for 10 blocks, 100 % for one block, but only about 2 % for
Bitcoin's 2016 blocks (two weeks). If Bitcoin adjusted after every block it would mostly react to luck (noise), and one
miner with a fake timestamp could move the difficulty a lot. The cost of the long window is that the difficulty reacts
slowly when hash power really changes (for example when many miners switch off), and the 4&times; clamp limits each
change even more.</p>

<h2>3. Part B - Proof of Stake: Casper FFG and slashing</h2>
{box("pos.txt")}
<p>Scenario 1: a checkpoint is justified when more than 2/3 of the active stake votes for a link from an already
justified source. It is finalised when the next checkpoint is also justified (two epochs). Scenario 2: one validator
signing two different blocks loses 2.41 ETH. Scenario 3: 20 validators doing the same at the same time lose
29.43 ETH each. Scenario 4: a surround vote is also detected.</p>
<p><b>Loss per validator against the number of validators slashed together</b> (64 validators &times; 32 ETH). Penalty =
balance/32 (initial) + balance &times; min(1, 3 &times; slashed stake / total stake) (correlated):</p>
<table><tr><th>Offenders</th><td>1</td><td>5</td><td>10</td><td>20</td><td>30</td></tr>
<tr><th>Loss (ETH)</th><td>2.41</td><td>8.06</td><td>15.15</td><td>29.43</td><td>32.00</td></tr></table>
{img("slashing.png")}
<p><b>Shape.</b> The loss grows in a straight line with the number of offenders (about 1.4 ETH per extra offender),
and then stays at the full 32 ETH from about 22 offenders. That is the point where 3 &times; slashed / total = 1,
i.e. when one third of all stake is slashed together.</p>
<p><b>Is it fair?</b> I think yes. One validator who double-signs is usually a mistake (for example the same key
running on two servers). One validator can never break the network, so the penalty is small. But if one third of the
stake breaks the rules at the same time, that is exactly the amount needed to finalise two conflicting checkpoints
(the Byzantine 1/3 limit). That is an attack on the whole network, so the penalty is everything. The penalty
measures the danger to the system, not only the individual mistake. A downside is that honest operators who make
the same mistake together (for example because of a bug in a popular client) can also lose a lot.</p>

<h2>4. Part B - Inactivity leak</h2>
<p>24 of 64 validators online (37.5 %), extended to 100 epochs. The 24 present validators vote from the current
justified checkpoint. Absent validators lose 1/64 of their balance per epoch after a grace period of 4 epochs.</p>
{box("leak.txt")}
{img("leak.png")}
<p>For the first 4 epochs nothing changes (grace period). After that the absent validators slowly lose balance, so
the voting share of the present validators rises: about 44 % at epoch 20, 51 % at epoch 40, 59 % at epoch 60. At epoch
82 it passes 2/3, justification starts again in that epoch, and epoch 82 is finalised in epoch 83. The present
validators' balances do not change.</p>
<p><b>Why the protocol prefers to stall.</b> With more than 1/3 of the validators missing, Casper cannot know if they
are offline or are building another chain on the other side of a network split. If it finalised anyway, the two
sides could finalise conflicting histories, which can never be undone. So it chooses safety over liveness: it stops
finalising (blocks can still be produced) and waits. The inactivity leak is the slow way to get back to 2/3, and it
also gives time for people to notice and fix the problem.</p>

<h2>5. Part C - Gossip network and partition (12 nodes, three seeds)</h2>
{box("gossip_seed1.txt")}
{box("gossip_seed2.txt")}
{box("gossip_seed3.txt")}
<p>In all three runs: in the split phase there were 2 (once 3) different tips with different heights. Both sides
built valid chains, they just could not see each other. After healing, all nodes converged to one tip. The nodes on
the lighter side switched to the heavier chain and recorded one deep reorganisation: <b>depth 3</b> (seed 1),
<b>depth 4</b> (seed 2) and <b>depth 5</b> (seed 3) - exactly the blocks their side mined during the split. The other
entries are depth 1: normal races when two blocks are found at almost the same time. The transactions that were in
the discarded blocks went back to the mempool (60, 78 and 84 times across all nodes) and were mined again later.
Just after healing some runs still had two tips; this is a tie or a race, and it was resolved by the next blocks.</p>
<p><b>Why longer partitions give deeper reorganisations.</b> During a partition each side keeps mining on its own
chain at a rate proportional to its hash power. So the number of blocks on the losing side grows linearly with the
length of the partition. When the network heals, all of these blocks are thrown away, so the reorganisation depth is
about (partition time) &times; (block rate of the losing side). A short split gives a 1-2 block reorg, a long split can
undo many "confirmed" blocks.</p>

<h2>6. CAP and safety / liveness</h2>
<p>The CAP theorem says that during a network partition a distributed system must choose between consistency (all
nodes agree) and availability (every node keeps working). Each of my three implementations makes a different choice.</p>
<p><b>Proof of Work chain with gossip (Parts A and C) - sacrifices consistency (AP).</b> When the network is split, both
sides keep mining and accepting transactions, so the system stays available. But the two sides disagree, and after
healing one side's blocks are reverted. Finality is only probabilistic: a block with more confirmations is less likely to
be reverted, but never impossible. The same happens if an attacker has more than 50 % of the hash power. In production
this is visible as reorganisations and their depth, a higher orphan/stale block rate, nodes or block explorers showing
different tips, and transactions going back to the mempool (in my simulation: depths 3, 4 and 5).</p>
<p><b>Casper FFG (Part B) - sacrifices liveness of finality (CP).</b> If more than 1/3 of the stake is offline or on the
other side of a partition, nothing can be justified or finalised, so finality stops instead of risking two conflicting
finalised checkpoints. Safety is kept. In production this shows as "finality lag" (number of epochs since the last
finalised checkpoint) growing, participation below 2/3, and inactivity-leak penalties appearing.</p>
<p><b>Slashing and the inactivity leak (Part B) - sacrifice the balances of honest but isolated validators.</b> To recover
liveness after a long partition, the leak drains validators that are not voting. But a validator that is honest and just
stuck on the wrong side of the split cannot be told apart from one that is offline, so it also loses money. This is
visible as balances of isolated validators going down during a long outage.</p>
<p>Ethereum actually combines both approaches: its fork choice (LMD-GHOST) keeps producing blocks during a partition
(available, like Proof of Work), while the Casper FFG finality layer stops (consistent). So users still get blocks, but
"finalised" only advances when it is safe.</p>
</body></html>"""

(ROOT / "report.html").write_text(page)
print("report.html created")
