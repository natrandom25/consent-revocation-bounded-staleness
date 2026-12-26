"""Comparator policies for the head-to-head run. These are our simplified readings of two published designs,
not their code. Same workload, same channel model and same metrics as sim2.py.

DGAC: gateway cache whose entries are valid for an explicit interval V; a ledger revocation event removes the entry;
      an expired or removed entry is re-read from the chain, and the request is denied if the gateway is offline.
TRUST: release guard that caches consent and the latest version; it is refreshed by pushed updates and by periodic
      heartbeats that carry the current version; the guard releases only if it has heard from the chain within tau_max
      (local clock), otherwise it denies. There is no per-request chain query after the first read.
"""
import numpy as np, bisect, math
from sim2 import *

def run_comp(W, policy, L=60.0, hb=15.0):
    times, states, drift, bad = W['times'], W['states'], W['drift'], W['bad']
    cfg = W['cfg']; T = cfg['T']
    out_s = [o[0] for o in W['outs']]; out_e = [o[1] for o in W['outs']]
    def online(e, t):
        i = bisect.bisect_right(out_s[e], t) - 1
        return not (i >= 0 and t < out_e[e][i])
    def truth(p, t):
        i = bisect.bisect_right(times[p], t) - 1
        return i + 1, states[p][i], i
    keys = ['ep','pat','t','rel','served','a_now','a_rel','queried','tr_last']
    C = {k: [] for k in keys}
    rng = np.random.default_rng(W['seed'] + 1000)
    for (e, p), S in W['streams'].items():
        kind = bad.get(e)
        pol = 'P1' if kind else policy
        # event messages: (arrival, ver, act, dropped)
        ev = [(a_, v_, ac_, d_, None) for (a_, v_, ac_, d_) in S['notes']] if pol in ('DGAC', 'TRUST') else []
        if pol == 'TRUST':        # heartbeats: sent every hb seconds, carry the current version and state
            msgs = []
            k = 0
            while k * hb < T:
                ts = k * hb; k += 1
                arr = ts + min(rng.lognormal(np.log(cfg['notif_med']), cfg['notif_sigma']), 600.0)
                v, a, _ = truth(p, ts)
                msgs.append((arr, v, a, bool(rng.random() < cfg['p_drop']), ts))
            ev = ev + msgs
            ev.sort(key=lambda x: x[0])
        ni = 0; cache = None; pending = None; last_heard = None
        for j in range(len(S['t'])):
            t = float(S['t'][j]); q = float(S['q'][j])
            if pending is not None and pending[0] <= t:
                cache = pending[1]; last_heard = max(last_heard or -1e9, pending[2]); pending = None
            while ni < len(ev) and ev[ni][0] <= t:
                arr, ver, act, dropped, ts = ev[ni]; ni += 1
                if dropped or not online(e, arr):
                    continue
                if pol == 'DGAC':
                    if not act:
                        cache = None            # revocation event removes the entry
                else:
                    if cache is not None and ver > cache[0]:
                        cache = [ver, act, ts if ts is not None else arr]
                    if cache is not None:
                        last_heard = arr if last_heard is None else max(last_heard, arr)
                        if ts is not None and ver == cache[0]: cache[2] = max(cache[2], ts)
            on = online(e, t); queried = False; need_verify = False
            if cache is None:
                need_verify = on
                if not on: served = False; rel = t
            elif pol == 'P1':
                served = cache[1]; rel = t
            elif pol == 'DGAC':
                age = (t - cache[2]) * (1.0 + drift[e])
                if age <= L: served = cache[1]; rel = t
                elif on: need_verify = True
                else: served = False; rel = t
            else:  # TRUST
                since = (t - (last_heard if last_heard is not None else -1e9)) * (1.0 + drift[e])
                if since <= L: served = cache[1]; rel = t
                else: served = False; rel = t
            if need_verify:
                tr_ = t + q / 2.0; v, a, _ = truth(p, tr_)
                pending = (t + q, [v, a, tr_], t + q)
                served = a; rel = t + q; queried = True
            v_rel, a_rel, i_rel = truth(p, rel)
            C['ep'].append(e); C['pat'].append(p); C['t'].append(t); C['rel'].append(rel)
            C['served'].append(bool(served)); C['a_now'].append(truth(p, t)[1]); C['a_rel'].append(a_rel)
            C['queried'].append(queried); C['tr_last'].append(times[p][i_rel] if not a_rel else np.nan)
    return {k: np.array(v) for k, v in C.items()}

def metrics_c(W, R):
    R2 = dict(R)
    for k in ('ver_rel','tv','cv','u_omit','u_recv'): R2[k] = np.zeros(len(R['ep']))
    return metrics(W, R2)
