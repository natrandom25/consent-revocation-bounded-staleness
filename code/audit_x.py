import numpy as np, bisect
from sim2 import *
def receipts(W, R, L, seed):
    # explicit receipt per served release: (receipt time rb, claimed version cv, claimed state)
    # honest and ignorer EPs cite their own cache (refresh time, cached version).
    # a forger cites a backdated receipt time drawn in [rel-Wd, rel] and the chain version at that time, the best
    # choice for passing rule R1 and the version check.
    rho = W['cfg']['drift']; Wd = L / (1.0 - rho)
    rng = np.random.default_rng(10_000 + seed)
    n = len(R['ep']); rb = np.array(R['tv'], float).copy(); cv = np.array(R['cv'], float).copy()
    kind = np.array([W['bad'].get(int(e), '') for e in R['ep']])
    for i in np.where((kind == 'falsifier') & R['served'])[0]:
        p = int(R['pat'][i]); cv[i] = bisect.bisect_right(W['times'][p], R['rel'][i])   # claims the current version
    for i in np.where((kind == 'forger') & R['served'])[0]:
        p = int(R['pat'][i]); rel = R['rel'][i]
        rb[i] = rng.uniform(max(0.0, rel - Wd), rel)
        k = bisect.bisect_right(W['times'][p], rb[i]); cv[i] = k   # chain version at rb
    return rb, cv, Wd
def chain_state(W, p, t):
    k = bisect.bisect_right(W['times'][p], t)
    return (k, bool(W['states'][p][k - 1])) if k else (0, False)
def audit_x(W, R, L, seed, A=60.0, variant='receipt', return_flags=False):
    cfg = W['cfg']; rb, cv, Wd = receipts(W, R, L, seed)
    kind = np.array([W['bad'].get(int(e), '') for e in R['ep']])
    served, a_rel, rel = R['served'], R['a_rel'], R['rel']
    # independent oracle: a violation is a release after revocation, later than the bound allows
    misb = served & ~a_rel & (kind != '') & ((rel - np.nan_to_num(R['tr_last'])) > Wd + 1e-6)
    omitted = (kind == 'omitter') & (R['u_omit'] < cfg['omit_prob'])
    receiver = omitted & (R['u_recv'] < cfg['receiver_report'])
    logged = served & ~omitted
    code = np.zeros(len(rel), int)
    for i in np.where(logged)[0]:
        p = int(R['pat'][i]); r = rel[i]; b = rb[i]
        if np.isnan(b): code[i] = 0; continue
        if variant == 'receipt':
            if r < b: code[i] = 4
            elif r - b > Wd + 1e-6: code[i] = 1
            else:
                v, a = chain_state(W, p, b)
                code[i] = 2 if v != cv[i] else (3 if not a else 0)
        else:   # claim-only: claimed version against chain version at release time
            v_now, _ = chain_state(W, p, r)
            code[i] = 2 if v_now != cv[i] else 0
    flag = (code != 0) | (receiver & served & ~a_rel)
    delay = np.ceil(rel / A) * A - rel
    res = {}
    unauth = served & ~a_rel & (kind != '')
    res['unauth_all'] = int(unauth.sum()); res['unauth_detected'] = int((unauth & flag).sum())
    res['unauth_within'] = int((unauth & ~misb).sum()); res['within_detected'] = int((unauth & ~misb & flag).sum())
    for k in ('ignorer', 'forger', 'falsifier', 'omitter'):
        mk = misb & (kind == k); res['events_' + k] = int(mk.sum()); res['tp_' + k] = int((mk & flag).sum())
    res['events'] = int(misb.sum()); res['tp'] = int((misb & flag).sum())
    res['false_pos'] = int((flag & (kind == '')).sum())
    res['delay'] = float(delay[misb & flag].mean()) if (misb & flag).any() else np.nan
    if return_flags: return res, flag, misb, delay
    return res

def audit(W, R, L, A=60.0, variant='receipt', return_flags=False):
    # notebook interface: same keys as before, computed with explicit receipts
    out = audit_x(W, R, L, W['seed'], A, variant, return_flags)
    res = out[0] if return_flags else out
    res['detect_rate'] = res['tp'] / res['events'] if res['events'] else np.nan
    res['delay_mean'] = res['delay']; res['false_pos_compliant'] = res['false_pos']
    return out if not return_flags else (res,) + out[1:]
if __name__ == '__main__':
    import pandas as pd
    cfg = {**BASE, 'n_bad': 4, 'kinds': ['ignorer', 'forger', 'falsifier', 'omitter']}
    for var in ('claim', 'receipt'):
        rows = []
        for sd in range(1, 11):
            W = make_workload(sd, cfg); R = run_policy(W, 'P5', 60.0)
            rows.append(audit_x(W, R, 60.0, sd, 60.0, var))
        d = pd.DataFrame(rows)
        r = lambda k: 100 * d['tp_' + k].sum() / max(d['events_' + k].sum(), 1)
        print(var, 'ign %.1f backdater %.1f falsifier %.1f omit %.1f all %.1f | fp/seed %.2f delay %.1f' % (r('ignorer'), r('forger'), r('falsifier'), r('omitter'), 100*d.tp.sum()/d.events.sum(), d.false_pos.mean(), d.delay.mean()))
        print('   unauthorised releases by bad EPs per seed %.1f; beyond bound %.1f; within bound %.1f; share of within-bound detected %.1f%%; share of all detected %.1f%%' % (d.unauth_all.mean(), d.events.mean(), d.unauth_within.mean(), 100*d.within_detected.sum()/max(d.unauth_within.sum(),1), 100*d.unauth_detected.sum()/d.unauth_all.sum()))
