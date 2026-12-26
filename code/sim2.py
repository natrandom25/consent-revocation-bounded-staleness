
import numpy as np, pandas as pd, bisect, math, time
from scipy import stats

BASE = dict(T=7200.0, n_ep=8, n_pat=80, req_per_stream=30,
            frac_revoke=0.4, frac_regrant=0.25, rev_lo=1800.0, rev_hi=5400.0,
            regrant_lo=600.0, regrant_hi=1800.0,
            notif_med=2.0, notif_sigma=0.8, p_drop=0.05,
            q_med=0.3, q_sigma=0.5, q_cap=3.0,
            up_mean=900.0, down_mean=240.0,
            drift=0.01, n_bad=3, omit_prob=0.5, receiver_report=0.7)

PROFILES = {   # connectivity profiles: mean uptime and mean outage length, in seconds
    'stable':    dict(up_mean=3600.0, down_mean=30.0),
    'flaky':     dict(up_mean=900.0,  down_mean=240.0),
    'partition': dict(up_mean=300.0,  down_mean=300.0)}

def make_workload(seed, cfg):
    rng = np.random.default_rng(seed)
    T, E, P = cfg['T'], cfg['n_ep'], cfg['n_pat']
    times, states = [], []
    for p in range(P):                      # consent timeline: grant, maybe revoke, maybe re-grant
        t = [0.0]; s = [True]
        if rng.random() < cfg['frac_revoke']:
            tr = rng.uniform(cfg['rev_lo'], cfg['rev_hi']); t.append(tr); s.append(False)
            if rng.random() < cfg['frac_regrant']:
                t.append(tr + rng.uniform(cfg['regrant_lo'], cfg['regrant_hi'])); s.append(True)
        times.append(t); states.append(s)
    outs = []                               # outage intervals per enforcement point (EP)
    for e in range(E):
        st, en = [], []
        t = rng.exponential(cfg['up_mean'])
        while t < T:
            d = rng.exponential(cfg['down_mean']); st.append(t); en.append(t + d)
            t = t + d + rng.exponential(cfg['up_mean'])
        outs.append((st, en))
    drift = rng.uniform(-cfg['drift'], cfg['drift'], E)     # clock-rate error per EP
    kinds = cfg.get('kinds', ['ignorer', 'forger', 'omitter'])   # 'forger' is the backdater; 'falsifier' claims a false version
    bad = {}
    for j, e in enumerate(rng.choice(E, size=cfg['n_bad'], replace=False)):
        bad[int(e)] = kinds[j % len(kinds)]
    streams = {}
    for e in range(E):
        for p in range(P):
            n = rng.poisson(cfg['req_per_stream'])
            tq = np.sort(rng.uniform(0, T, n))
            q = np.minimum(rng.lognormal(np.log(cfg['q_med']), cfg['q_sigma'], n), cfg['q_cap'])
            notes = []
            for k in range(1, len(times[p])):
                arr = times[p][k] + min(rng.lognormal(np.log(cfg['notif_med']), cfg['notif_sigma']), 600.0)
                notes.append((arr, k + 1, bool(states[p][k]), bool(rng.random() < cfg['p_drop'])))
            streams[(e, p)] = dict(t=tq, q=q, notes=sorted(notes),
                                   u_omit=rng.random(n), u_recv=rng.random(n))
    return dict(cfg=cfg, times=times, states=states, outs=outs, drift=drift, bad=bad, streams=streams, seed=seed)

def run_policy(W, policy, L=60.0):
    # policy: P1 on-chain only | P2 notification | P3 notification + verification (fail-open)
    #         P4 verification + lease (fail-closed) | P5 = P4 decisions plus audit (see audit())
    times, states, drift, bad = W['times'], W['states'], W['drift'], W['bad']
    out_s = [o[0] for o in W['outs']]; out_e = [o[1] for o in W['outs']]
    def online(e, t):
        i = bisect.bisect_right(out_s[e], t) - 1
        return not (i >= 0 and t < out_e[e][i])
    def truth(p, t):
        i = bisect.bisect_right(times[p], t) - 1
        return i + 1, states[p][i], i
    keys = ['ep','pat','t','rel','served','a_now','a_rel','ver_rel','tv','cv','queried','tr_last','u_omit','u_recv']
    C = {k: [] for k in keys}
    for (e, p), S in W['streams'].items():
        kind = bad.get(e)
        pol = 'P1' if kind else ('P4' if policy == 'P5' else policy)   # misbehaving EPs never verify
        notes = S['notes'] if pol in ('P2', 'P3', 'P4N') else []
        ni = 0; cache = None; pending = None
        for j in range(len(S['t'])):
            t = float(S['t'][j]); q = float(S['q'][j])
            if pending is not None and pending[0] <= t:          # a refresh counts only once its query has completed
                cache = pending[1]; pending = None
            while ni < len(notes) and notes[ni][0] <= t:
                arr, ver, act, dropped = notes[ni]; ni += 1
                if dropped or cache is None or not online(e, arr):
                    continue                                   # lost, or EP not listening
                if pol == 'P2' or ver > cache[0]:              # P2 applies in arrival order, P3 only newer versions
                    cache[0] = ver; cache[1] = act
            on = online(e, t); queried = False
            need_verify = False
            if cache is None:
                need_verify = on
                if not on:
                    served = False; rel = t
            elif pol in ('P1', 'P2'):
                served = cache[1]; rel = t
            elif pol == 'P3':
                need_verify = on and (t - cache[2]) > L
                if not need_verify:
                    served = cache[1]; rel = t
            else:                                              # P4: lease on a local clock with drift
                age = (t - cache[2]) * (1.0 + drift[e])
                if age <= L:
                    served = cache[1]; rel = t
                elif on:
                    need_verify = True
                else:
                    served = False; rel = t                    # lease expired and offline: fail closed
            if need_verify:
                tr_ = t + q / 2.0; v, a, _ = truth(p, tr_)
                pending = (t + q, [v, a, tr_])
                served = a; rel = t + q; queried = True
                rv_, ra_, rt_ = v, a, tr_
            v_rel, a_rel, i_rel = truth(p, rel)
            C['ep'].append(e); C['pat'].append(p); C['t'].append(t); C['rel'].append(rel)
            C['served'].append(bool(served)); C['a_now'].append(truth(p, t)[1]); C['a_rel'].append(a_rel)
            C['ver_rel'].append(v_rel)
            C['tv'].append(rt_ if queried else (cache[2] if cache else np.nan)); C['cv'].append(rv_ if queried else (cache[0] if cache else 0))
            C['queried'].append(queried)
            C['tr_last'].append(times[p][i_rel] if not a_rel else np.nan)
            C['u_omit'].append(float(S['u_omit'][j])); C['u_recv'].append(float(S['u_recv'][j]))
    return {k: np.array(v) for k, v in C.items()}

def n_revocations(W):
    return sum(1 for p in range(len(W['times'])) for s in W['states'][p] if not s)

def metrics(W, R):
    bad = list(W['bad'].keys()); comp = ~np.isin(R['ep'], bad)
    out = {}
    for tag, m in (('c', comp), ('all', np.ones(len(comp), bool))):
        a_rel = R['a_rel'][m]; sv = R['served'][m]
        out['stale_' + tag] = float((sv & ~a_rel).sum() / max((~a_rel).sum(), 1))
        out['denial_' + tag] = float(((~sv) & a_rel).sum() / max(a_rel.sum(), 1))
        out['unauth_' + tag] = int((sv & ~a_rel).sum())
    m = comp & R['served'] & ~R['a_rel']
    ev = n_revocations(W)
    if m.any():
        d = pd.DataFrame({'p': R['pat'][m], 'tr': R['tr_last'][m], 'x': R['rel'][m] - R['tr_last'][m]})
        g = d.groupby(['p', 'tr']).x.max().values
    else:
        g = np.array([])
    allx = np.concatenate([g, np.zeros(max(ev - len(g), 0))])
    out['expo_mean'] = float(allx.mean()) if ev else 0.0
    out['expo_p95'] = float(np.percentile(allx, 95)) if ev else 0.0
    out['expo_max'] = float(allx.max()) if ev else 0.0
    out['queries_per_req'] = float(R['queried'].mean())
    return out
