import sys; sys.path.insert(0,'.')
from compare_x import *
SEEDS=list(range(1,11))
def ci(x):
    x=np.asarray(x,float); n=len(x); m=x.mean(); s=x.std(ddof=1)
    return m, stats.t.ppf(0.975,n-1)*s/np.sqrt(n)
rows=[]
def go(tag,cfg,hb=15.0):
    for sd in SEEDS:
        W=make_workload(sd,cfg)
        for pol in ['P4','DGAC','TRUST']:
            R=run_policy(W,'P4',60.0) if pol=='P4' else run_comp(W,pol,60.0,hb)
            m=metrics(W,R) if pol=='P4' else metrics_c(W,R)
            m.update(scn=tag,policy=pol,seed=sd); rows.append(m)
for prof,kw in PROFILES.items(): go('profile:'+prof,{**BASE,**kw})
for pd_ in (0.05,0.30,0.60): go(f'flaky_pdrop:{pd_}',{**BASE,**PROFILES['flaky'],'p_drop':pd_})
df=pd.DataFrame(rows); df.to_csv('../nbrun2/results/E_compare_raw.csv',index=False)
out=[]
for (scn,pol),g in df.groupby(['scn','policy'],sort=False):
    r=dict(scn=scn,policy=pol)
    for c in ['stale_c','denial_c','expo_mean','expo_max','queries_per_req']:
        m,h=ci(g[c]); r[c]=m; r[c+'_ci']=h
    out.append(r)
S=pd.DataFrame(out); S.to_csv('../nbrun2/results/E_compare.csv',index=False)
pd.set_option('display.width',250); pd.set_option('display.float_format',lambda x:f'{x:.4f}')
print(S[['scn','policy','stale_c','denial_c','expo_mean','expo_max','queries_per_req']].to_string())
