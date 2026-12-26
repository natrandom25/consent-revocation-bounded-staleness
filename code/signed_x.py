# Authenticated receipts in the simulation: real ECDSA (secp256k1) over keccak of the receipt fields.
# Compares claim-only, unsigned receipt and signed receipt audit, by attack.
import numpy as np, pandas as pd
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_abi import encode
from eth_utils import keccak
from audit_x import *

def rec_hash(ep, p, v, tr_ms, ts_ms, nonce):
    return keccak(encode(['address', 'uint256', 'uint64', 'uint64', 'uint64', 'uint256'], [ep, p, v, tr_ms, ts_ms, nonce]))

def sign_rec(key, ep, p, v, tr, ts, nonce):
    return Account.sign_message(encode_defunct(rec_hash(ep, p, v, int(round(tr * 1000)), int(round(ts * 1000)), nonce)), key).signature

def verify_rec(sig, ep, p, v, tr, ts, nonce):
    try: return Account.recover_message(encode_defunct(rec_hash(ep, p, v, int(round(tr * 1000)), int(round(ts * 1000)), nonce)), signature=sig) == ep
    except Exception: return False

def rules_flag(W, p, rel, b, cv, Wd):
    if rel < b: return True
    if rel - b > Wd + 1e-6: return True
    v, a = chain_state(W, p, b)
    return v != cv or not a

def signed_audit(seed, cfg, L=60.0, n_sample=400, n_attack=200):
    W = make_workload(seed, cfg); R = run_policy(W, 'P5', L)
    rb, cv, Wd = receipts(W, R, L, seed)
    rng = np.random.default_rng(20_000 + seed)
    n_ep = cfg['n_ep']; keys = [Account.create(extra_entropy=bytes([seed, k, 7])) for k in range(n_ep)]
    attacker = Account.create(extra_entropy=bytes([seed, 99]))
    kind = np.array([W['bad'].get(int(e), '') for e in R['ep']])   # misbehaving kind of the EP that made each release
    out = {}
    # 1. self-signed receipts of misbehaving and honest EPs verify, so the signature changes nothing for them
    served = np.where(R['served'] & ~np.isnan(rb))[0]
    pick = rng.choice(served, size=min(n_sample, len(served)), replace=False)
    ok = 0
    for n, i in enumerate(pick):
        e = int(R['ep'][i]); p = int(R['pat'][i])
        sig = sign_rec(keys[e].key, keys[e].address, p, int(cv[i]), rb[i], R['rel'][i], n)
        ok += verify_rec(sig, keys[e].address, p, int(cv[i]), rb[i], R['rel'][i], n)
    out['self_signed_verified'] = ok; out['self_signed_tested'] = len(pick)
    # 2. framing of honest EPs: injected receipts and altered receipts, in the name of an honest EP
    honest = [e for e in range(n_ep) if e not in W['bad']]
    assert len(honest) == n_ep - len(W['bad']) and all(kind[R['ep'] == e][0] == '' for e in honest)
    inj_unsigned = inj_signed = alt_unsigned = alt_signed = 0
    revs = [(p, t) for p in range(cfg['n_pat']) for t in W['times'][p][1::2]]       # revocation times (index 1,3,..)
    for n in range(n_attack):
        e = int(rng.choice(honest)); p, rv = revs[rng.integers(len(revs))]
        # injected: attacker signs a stale receipt in the honest EP's name
        ts = rv + rng.uniform(1, 120); b = ts - rng.uniform(Wd + 1, 600)
        v, _ = chain_state(W, p, max(b, 0.0))
        sig = sign_rec(attacker.key, keys[e].address, p, v, max(b, 0.0), ts, 900_000 + n)
        inj_unsigned += rules_flag(W, p, ts, max(b, 0.0), v, Wd)                       # unsigned audit blames the EP
        inj_signed += verify_rec(sig, keys[e].address, p, v, max(b, 0.0), ts, 900_000 + n) and rules_flag(W, p, ts, max(b, 0.0), v, Wd)
    genuine = [i for i in served if kind[i] == '' and int(R['ep'][i]) not in W['bad'] and not rules_flag(W, int(R['pat'][i]), R['rel'][i], rb[i], int(cv[i]), Wd)]
    for n, i in enumerate(rng.choice(genuine, size=min(n_attack, len(genuine)), replace=False)):
        e = int(R['ep'][i]); p = int(R['pat'][i])
        sig = sign_rec(keys[e].key, keys[e].address, p, int(cv[i]), rb[i], R['rel'][i], 800_000 + n)        # honest signature
        b2 = rb[i] - rng.uniform(Wd + 1, 300)                                                              # attacker alters the receipt time
        alt_unsigned += rules_flag(W, p, R['rel'][i], max(b2, 0.0), int(cv[i]), Wd)
        alt_signed += verify_rec(sig, keys[e].address, p, int(cv[i]), max(b2, 0.0), R['rel'][i], 800_000 + n) and rules_flag(W, p, R['rel'][i], max(b2, 0.0), int(cv[i]), Wd)
    out.update(inj_unsigned=inj_unsigned, inj_signed=inj_signed, alt_unsigned=alt_unsigned, alt_signed=alt_signed, n_attack=n_attack,
               n_alt=min(n_attack, len(genuine)))
    # 3. detection of the four self-signed attacks by the three audits (unsigned receipt = signed receipt for them)
    for var in ('claim', 'receipt'):
        r = audit_x(W, R, L, seed, 60.0, var)
        for k in ('ignorer', 'forger', 'falsifier', 'omitter'):
            out[f'{var}_{k}'] = (r['tp_' + k], r['events_' + k])
        out[f'{var}_fp'] = r['false_pos']
    return out

if __name__ == '__main__':
    import time
    cfg = {**BASE, 'n_bad': 4, 'kinds': ['ignorer', 'forger', 'falsifier', 'omitter']}
    t0 = time.time(); rows = [signed_audit(sd, cfg) for sd in range(1, 11)]
    print('seconds', round(time.time() - t0))
    S = lambda k: sum(r[k] for r in rows)
    print('self-signed receipts verified: %d of %d' % (S('self_signed_verified'), S('self_signed_tested')))
    print('framing by injection: honest EP blamed, unsigned %d of %d, signed %d' % (S('inj_unsigned'), S('n_attack'), S('inj_signed')))
    print('framing by alteration: honest EP blamed, unsigned %d of %d, signed %d' % (S('alt_unsigned'), S('n_alt'), S('alt_signed')))
    for var in ('claim', 'receipt'):
        print(var, {k: round(100 * sum(r[f'{var}_{k}'][0] for r in rows) / sum(r[f'{var}_{k}'][1] for r in rows), 1) for k in ('ignorer', 'forger', 'falsifier', 'omitter')}, 'fp', S(var + '_fp'))
