# Signed-receipt tests on the EVM test chain (py-evm). Needs evm.py, evm2.py in the same folder.
import random, numpy as np, pandas as pd
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_abi import encode
from eth_utils import keccak
from web3.logs import DISCARD
import evm, evm2
evm2.deploy, evm2.send = evm.deploy, evm.send
from evm import deploy, send
from evm2 import oracle_code

def digest(w3, c, ep, patient, rb, cv, rel, nonce):
    h = keccak(encode(['address','uint256','address','address','uint64','uint64','uint64','uint256'],
                      [c.address, w3.eth.chain_id, ep, patient, rb, cv, rel, nonce]))
    return h

def sign(w3, c, key, ep, patient, rb, cv, rel, nonce):
    h = digest(w3, c, ep, patient, rb, cv, rel, nonce)
    return Account.sign_message(encode_defunct(h), key).signature

def code_of(c, r):
    ev = c.events.ReleaseLogged().process_receipt(r, errors=DISCARD)
    return int(ev[0]['args']['code'])

def reverts(fn, who):
    try: send_ = evm.send(fn.w3 if hasattr(fn,'w3') else None, fn, who)
    except Exception as e: return True, str(e)[:60]
    return False, ''

def signed_experiment(src, lease_blocks=5, steps=300, seed=11):
    rnd = random.Random(seed)
    w3, tester, c, acc, _ = deploy(lease_blocks, src)
    keys = tester.backend.account_keys
    ADMIN, EPS, PATS, RELAY = acc[0], acc[1:4], acc[4:8], acc[9]
    ekey = [keys[i].to_hex() if hasattr(keys[i], 'to_hex') else bytes(keys[i]) for i in (1, 2, 3)]
    for e in EPS: send(w3, c.functions.registerEP(e), ADMIN)
    hist = {p: [] for p in PATS}
    for p in PATS:
        r = send(w3, c.functions.grantConsent(), p); hist[p].append((r.blockNumber, True))
    nonce = 0; rows = []; gas_signed = []; gas_plain = []
    for s in range(steps):
        tester.mine_blocks(1)
        if rnd.random() < 0.15:
            p = rnd.choice(PATS); act = hist[p][-1][1]
            r = send(w3, c.functions.revokeConsent() if act else c.functions.grantConsent(), p)
            hist[p].append((r.blockNumber, not act)); continue
        k = rnd.randrange(3); e = EPS[k]; p = rnd.choice(PATS)
        now = w3.eth.block_number
        v_now, a_now = c.functions.stateAt(p, now).call()
        # receipt block: fresh, or an old one (ignorer), or a backdated one chosen inside the lease window
        mode = rnd.choice(['fresh', 'stale', 'backdated'])
        rb = now if mode == 'fresh' else (max(1, now - rnd.randint(lease_blocks + 1, 4 * lease_blocks)) if mode == 'stale'
                                           else max(1, now - rnd.randint(0, lease_blocks)))
        cv = c.functions.stateAt(p, rb).call()[0]
        nonce += 1
        rel = now + 1                                   # the log transaction is mined in the next block
        sig = sign(w3, c, ekey[k], e, p, rb, cv, rel, nonce)
        r = send(w3, c.functions.logSigned(e, p, rb, cv, rel, nonce, sig), RELAY)   # a third party relays it
        got = code_of(c, r); exp = oracle_code(hist[p], rb, cv, r.blockNumber, lease_blocks)
        gas_signed.append(r.gasUsed)
        r2 = send(w3, c.functions.logRelease(p, rb, cv), e); gas_plain.append(r2.gasUsed)
        rows.append(dict(mode=mode, got=got, expected=exp))
    df = pd.DataFrame(rows)
    # attacks on signed logging, each must revert
    p = PATS[0]; e = EPS[0]; key = ekey[0]; now = w3.eth.block_number
    cv = c.functions.stateAt(p, now).call()[0]
    def attempt(name, **kw):
        a = dict(ep=e, patient=p, rb=now, cv=cv, rel=now + 1, nonce=10_000 + len(res), key=key, who=RELAY)
        a.update(kw)
        sig = a.get('sig') or sign(w3, c, a['key'], a['ep'], a['patient'], a['rb'], a['cv'], a['rel'], a['nonce'])
        fn = c.functions.logSigned(a['ep'], a['patient'], a['rb'], a['cv'], a['rel'], a['nonce'], sig)
        try: send(w3, fn, a['who']); res[name] = 'accepted'
        except Exception as ex: res[name] = 'rejected'
        return a
    res = {}
    a = attempt('valid receipt, relayed by a third party')
    # replay of exactly the same signed receipt
    sig = sign(w3, c, key, e, p, now, cv, now + 1, 10_000)
    try: send(w3, c.functions.logSigned(e, p, now, cv, now + 1, 10_000, sig), RELAY); res['replay of a used nonce'] = 'accepted'
    except Exception: res['replay of a used nonce'] = 'rejected'
    attempt('receipt block altered after signing', sig=sign(w3, c, key, e, p, now, cv, now + 1, 20_001), rb=now - 1, nonce=20_001)
    attempt('claimed version altered after signing', sig=sign(w3, c, key, e, p, now, cv, now + 1, 20_002), cv=cv + 1, nonce=20_002)
    attempt('signed by a key that is not the EP', key=ekey[1], nonce=20_003)
    attempt('EP address swapped to an honest EP', sig=sign(w3, c, key, e, p, now, cv, now + 1, 20_004), ep=EPS[1], nonce=20_004)
    attempt('release block older than the freshness window', rel=now - 10, nonce=20_005)
    return df, res, float(np.mean(gas_signed)), float(np.mean(gas_plain)), c.functions.violations().call()

if __name__ == '__main__':
    src = open('ConsentRevocation.sol').read()
    df, res, gs, gp, nv = signed_experiment(src)
    print('rows', len(df), 'agreement with oracle', float((df.got == df.expected).mean()))
    print(df.groupby('mode').got.value_counts().unstack(fill_value=0))
    for k, v in res.items(): print(' ', k, '->', v)
    print('mean gas logSigned %.0f, logRelease %.0f' % (gs, gp))
