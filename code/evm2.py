
from web3.logs import DISCARD
import numpy as np, pandas as pd, time, random

def code_of(c, r):
    ev = c.events.ReleaseLogged().process_receipt(r, errors=DISCARD)
    return int(ev[0]['args']['code'])

def oracle_state(hist, blk):
    # independent Python implementation of stateAt: hist = list of (block, active)
    v, a = 0, False
    for k, (b, act) in enumerate(hist):
        if b <= blk: v, a = k + 1, act
    return v, a

def oracle_code(hist, receipt_block, claimed_version, release_block, lease_blocks):
    if release_block < receipt_block: return 4
    if release_block - receipt_block > lease_blocks: return 1
    v, a = oracle_state(hist, receipt_block)
    if v != claimed_version: return 2
    if not a: return 3
    return 0

def agreement_experiment(src, lease_blocks=5, steps=400, seed=7):
    rnd = random.Random(seed)
    w3, tester, c, acc, _ = deploy(lease_blocks, src)
    ADMIN, EPS, PATS = acc[0], acc[1:4], acc[4:10]
    for e in EPS: send(w3, c.functions.registerEP(e), ADMIN)
    hist = {p: [] for p in PATS}
    for p in PATS:
        r = send(w3, c.functions.grantConsent(), p); hist[p].append((r.blockNumber, True))
    receipts = {(e, p): None for e in range(3) for p in PATS}
    rows = []
    for s in range(steps):
        tester.mine_blocks(1)
        if rnd.random() < 0.12:                                   # a patient toggles consent
            p = rnd.choice(PATS); act = hist[p][-1][1]
            r = send(w3, c.functions.revokeConsent() if act else c.functions.grantConsent(), p)
            hist[p].append((r.blockNumber, not act)); continue
        e = rnd.randrange(3); p = rnd.choice(PATS); now = w3.eth.block_number
        v, a = c.functions.stateAt(p, now).call()
        rec = receipts[(e, p)]
        if e == 0:                                                # compliant: reuse receipt inside lease, else refresh
            if rec is None or now - rec[0] > lease_blocks:
                if not a: receipts[(e, p)] = None; continue
                rec = (now, v); receipts[(e, p)] = rec
        elif e == 1:                                              # ignorer: keeps its first receipt forever
            if rec is None:
                if not a: continue
                rec = (now, v); receipts[(e, p)] = rec
        else:                                                     # falsifier: fresh receipt, wrong version when revoked
            rec = (now, v if a else (v - 1 if rnd.random() < 0.5 else v))
        r = send(w3, c.functions.logRelease(p, rec[0], rec[1]), EPS[e])
        got = code_of(c, r)
        exp = oracle_code(hist[p], rec[0], rec[1], r.blockNumber, lease_blocks)
        rows.append(dict(ep=['compliant', 'ignorer', 'falsifier'][e], got=got, expected=exp, age=r.blockNumber - rec[0]))
    df = pd.DataFrame(rows)
    # reverts that must happen
    checks = {}
    try: send(w3, c.functions.logRelease(PATS[0], 1, 1), PATS[0]); checks['non-EP log rejected'] = False
    except Exception: checks['non-EP log rejected'] = True
    p = PATS[0]
    try:
        last_active = hist[p][-1][1]
        send(w3, c.functions.grantConsent() if last_active else c.functions.revokeConsent(), p); checks['repeat grant/revoke rejected'] = False
    except Exception: checks['repeat grant/revoke rejected'] = True
    r = send(w3, c.functions.logRelease(PATS[1], w3.eth.block_number + 50, 1), EPS[0])
    checks['future receipt gives code 4'] = (code_of(c, r) == 4)
    return df, checks, c.functions.violations().call()

def gas_experiment(src, lease_blocks=5, n_rev=1000, seed=3):
    rnd = random.Random(seed)
    w3, tester, c, acc, g_dep = deploy(lease_blocks, src)
    ADMIN, EPS, PATS = acc[0], acc[1:4], acc[4:10]
    for e in EPS: send(w3, c.functions.registerEP(e), ADMIN)
    g_grant, g_rev = [], []
    first_grant = {}
    import time as _t; _t0=_t.time()
    for i in range(n_rev):
        if i % 100 == 0: print('rev', i, round(_t.time()-_t0,1), flush=True)                                        # n_rev revocations, spread over 6 patients
        p = PATS[i % len(PATS)]
        r = send(w3, c.functions.grantConsent(), p); g_grant.append(r.gasUsed)
        tester.mine_blocks(1)
        r = send(w3, c.functions.revokeConsent(), p); g_rev.append(r.gasUsed)
    # releases: compliant (code 0) and violating
    p = PATS[0]; send(w3, c.functions.grantConsent(), p)
    now = w3.eth.block_number; v, a = c.functions.stateAt(p, now).call()
    g_ok = [send(w3, c.functions.logRelease(p, now, v), EPS[0]).gasUsed for _ in range(30)]
    tester.mine_blocks(lease_blocks + 3)
    g_bad = [send(w3, c.functions.logRelease(p, now, v), EPS[1]).gasUsed for _ in range(30)]
    # batch commit and challenge, by batch size
    batch = []; nb_committed = 0
    for B in (16, 64, 256, 1024):
        leaves = [c.functions.leafOf(p, now, v, now + (i % 3)).call() for i in range(min(B, 256))]
        leaves = (leaves * ((B + len(leaves) - 1) // len(leaves)))[:B] if B > 256 else leaves
        # make leaves unique so proofs are well defined
        uniq = [Web3.keccak(bytes(l) + i.to_bytes(4, 'big')) for i, l in enumerate(leaves)]
        root, proofs = merkle(uniq)
        rc = send(w3, c.functions.commitBatch(root, B), EPS[2])
        batch.append(dict(B=B, depth=len(proofs[0]), commit_gas=rc.gasUsed)); nb_committed += 1
    # one real challenge with a valid entry, to measure challenge gas by depth
    ch = []
    for B in (16, 64, 256):
        # distinct leaves via distinct release blocks inside the lease window is not possible for B>3,
        # so vary receiptBlock (all still valid receipts at their own state) to keep entries unique
        entries = [(p, max(now - (i % 5), 0), v, now - (i // 5)) for i in range(B)]
        leaves = [c.functions.leafOf(*x).call() for x in entries]
        root, proofs = merkle(leaves)
        rc = send(w3, c.functions.commitBatch(root, B), EPS[2])
        bid = nb_committed; nb_committed += 1
        rchal = send(w3, c.functions.challenge(bid, *entries[B // 2], proofs[B // 2]), ADMIN)
        ch.append(dict(B=B, depth=len(proofs[B // 2]), challenge_gas=rchal.gasUsed))
    return dict(deploy=g_dep, grant=np.array(g_grant), revoke=np.array(g_rev), log_ok=np.array(g_ok),
                log_bad=np.array(g_bad), batch=pd.DataFrame(batch), challenge=pd.DataFrame(ch))
