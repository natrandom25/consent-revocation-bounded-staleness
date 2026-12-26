import pandas as pd, numpy as np, matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
plt.rcParams.update({'font.size':9,'axes.titlesize':9,'axes.labelsize':9,'xtick.labelsize':8,'ytick.labelsize':8,'legend.fontsize':8,'axes.spines.top':False,'axes.spines.right':False,'savefig.dpi':300})
R='../'
e=pd.read_csv('outputs/E5_compare.csv')
pol=[('P4','P4 (version check, lease)','#009E73'),('P4N','P4N (lease, push)','#CC79A7'),('DGAC','DGAC-style','#D55E00'),('TRUST','TrustDS-style','#999933')]
hatch={'P4':'','P4N':'//','DGAC':'..','TRUST':'xx'}
loss=['loss:0.05','loss:0.3','loss:0.6']; lab=['5%','30%','60%']
fig,ax=plt.subplots(1,2,figsize=(7.2,3.1))
w=0.2
for k,(p,l,c) in enumerate(pol):
    d=e[e.policy==p].set_index('scn').loc[loss]
    x=np.arange(3)+(k-1.5)*w
    ax[0].bar(x,d.expo_mean_mean,w,yerr=d.expo_mean_ci,color=c,edgecolor='black',linewidth=0.5,hatch=hatch[p],label=l,capsize=2,error_kw={'linewidth':0.8})
    ax[1].bar(x,d.expo_max_mean,w,color=c,edgecolor='black',linewidth=0.5,hatch=hatch[p])
ax[1].axhline(60.6,color='black',ls='--',lw=1); ax[1].text(2.45,62,'bound 60.6 s',ha='right',fontsize=8)
for a,t,y in ((ax[0],'(a) Mean exposure per revocation','Mean exposure (s)'),(ax[1],'(b) Largest exposure in a run','Largest exposure, mean over seeds (s)')):
    a.set_xticks(range(3)); a.set_xticklabels(lab); a.set_xlabel('Pushed notifications lost'); a.set_ylabel(y); a.set_title(t,loc='left')
ax[1].set_ylim(0,72); ax[0].set_ylim(0,4.4)
fig.legend(*ax[0].get_legend_handles_labels(),loc='lower center',ncol=4,frameon=False,bbox_to_anchor=(0.5,-0.01))
fig.tight_layout(rect=(0,0.08,1,1))
fig.savefig('outputs/figures/paper_fig13_head_to_head.png'); plt.close(fig)
s=pd.read_csv('data/sepolia_delay.csv'); s['tot']=s.confirm_s+s.visible_extra_s
fig,ax=plt.subplots(figsize=(4.6,3.0))
for op,m,c in (('revoke','o','#009E73'),('grant','s','#777777')):
    d=s[s.op==op]; ax.scatter(d.i,d.tot,marker=m,s=18,color=c,label=op)
ax.set_ylim(0,20); ax.set_xlabel('Round (one revocation and one grant per round)'); ax.set_ylabel('Submission to visible (s)')
ax.legend(loc='upper center',ncol=2,frameon=False,bbox_to_anchor=(0.5,1.14))
fig.tight_layout(); fig.savefig('outputs/figures/paper_fig14_sepolia.png'); plt.close(fig)
print(s.groupby('op').tot.agg(['median','max']))
