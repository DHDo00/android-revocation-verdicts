"""Plot request timing, rank, support and cost."""
from pathlib import Path
from collections import Counter
import csv
import subprocess
import tempfile
import numpy as np
import matplotlib as mpl
mpl.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.ticker import LogFormatterMathtext
from PIL import Image, ImageDraw, ImageFont

ROOT=Path(__file__).resolve().parent
import json,sys
LAB=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else ROOT.parent/'onsite'
OUT=ROOT.parent/'src'/'figures'
OUT.mkdir(parents=True,exist_ok=True)
INK='#172c3b'
NAVY='#1c4965'
TEAL='#006f73'
MID='#8cc5c6'
PALE='#e1f0f2'
WHITE='white'
RUST='#a14624'
DENSITY=mpl.colors.LinearSegmentedColormap.from_list(
    'report_counts',['#f7fbfc','#cde8e9','#8cc5c6','#317583','#275e7c','#17354e'],51)
mpl.rcParams.update({
    'font.family':'Liberation Sans','font.size':8.2,'mathtext.fontset':'stix',
    'axes.titlesize':8.7,'axes.titleweight':'bold','axes.titlepad':6,
    'axes.labelsize':8.1,'axes.linewidth':.6,'axes.edgecolor':INK,'axes.axisbelow':True,
    'axes.labelcolor':INK,'text.color':INK,'xtick.color':INK,'ytick.color':INK,
    'xtick.direction':'in','ytick.direction':'in','xtick.major.size':2.5,'ytick.major.size':2.5,
    'xtick.major.width':.55,'ytick.major.width':.55,'xtick.labelsize':7.6,'ytick.labelsize':7.6,
    'legend.frameon':False,'legend.fontsize':7.6,'legend.borderpad':0,'legend.borderaxespad':0,
    'legend.handlelength':1.35,'legend.columnspacing':1.1,'legend.handletextpad':.45,
    'grid.color':'#d7e0e4','grid.linewidth':.45,'hatch.linewidth':.47,'svg.fonttype':'none',
    'svg.hashsalt':'sec27-archive','pdf.fonttype':42,'axes.unicode_minus':False})


def rows(file):
    with (ROOT.parent/file).open(newline='') as f:return list(csv.DictReader(f))
def finish(fig,stem):
    fig.savefig(OUT/(stem+'.pdf'),metadata={'CreationDate':None,'ModDate':None})
    fig.savefig(ROOT/(stem+'.png'),dpi=210)
    plt.close(fig)
def trace():
    base=LAB/'study/p11/overlap'
    def select(name):return [p for p in rows(base/(name+'3.csv')) if p['cycle']=='4']
    ev=sorted(select('requests'),key=lambda r:int(r['start_ns']))
    obs=sorted(select('observers'),key=lambda r:int(r['arrival_ns']))
    clock=select('timing')[0]
    assert ''.join(x['outcome'] for x in obs)=='DRRDDDDD'
    assert ''.join(x['outcome'] for x in ev)=='RRDDDDDD'
    t=int(ev[0]['start_ns'])
    ms=lambda x:(int(x)-t)/1e6
    fig,(a,b)=plt.subplots(1,2,figsize=(4.8,2.03),gridspec_kw={'width_ratios':[1.33,1]})
    fig.subplots_adjust(left=.087,right=.985,bottom=.215,top=.837,wspace=.39)
    a.set_title('(a) Worker intervals',loc='left')
    b.set_title('(b) Arrival order',loc='left')
    a.axvspan(ms(clock['transition_ns']),ms(clock['switched_ns']),color='#e4e5e7')
    for j,x in enumerate(ev):
        y=x['outcome']; lo=ms(x['start_ns']);hi=ms(x['end_ns'])
        a.barh(j+1,hi-lo,left=lo,height=.57,fc=MID if y=='R' else WHITE,
               ec=TEAL if y=='R' else NAVY,hatch=None if y=='R' else '////',lw=.75)
    a.set(xlim=(-.2,19.4),xticks=[0,5,10,15],xlabel='From first start (ms)',ylabel='Start rank')
    for j,x in enumerate(obs):
        t1=ms(x['arrival_ns'])
        y=x['outcome']
        b.plot(t1,j+1,'o' if y=='R' else 's',ms=4.2,markerfacecolor=TEAL if y=='R' else WHITE,markeredgecolor=TEAL if y=='R' else NAVY)
        if j<3:b.text(t1+.5,j+1,f'{y}  {t1:.3f}',fontsize=7.3,ha='left',va='center',color=RUST if not j else TEAL)
    b.set(xlim=(13.5,22.1),xticks=[14,16,18,20,22],xlabel='From first start (ms)',ylabel='Arrival rank')
    for ax in [a,b]:
        ax.set_ylim(8.6,.35)
        ax.set_yticks(range(1,9))
        ax.grid(axis='x')
    finish(fig,'04-observer')

def ranks():
    fig,(a,b)=plt.subplots(1,2,figsize=(4.8,1.93),gridspec_kw={'width_ratios':[1.08,1]})
    fig.subplots_adjust(left=.105,right=.98,bottom=.27,top=.83,wspace=.46)
    a.set_title('(a) First request in batch',loc='left')
    b.set_title('(b) Prefix depth required',loc='left')
    for i,site in enumerate(['phone','virtual','p11']):
        ar=Counter()
        for session in range(1,4):
            calls=rows(f'paired/evidence/{site}/requests{session}.csv')
            for cycle in range(1,145):
                group=sorted((x for x in calls if int(x['cycle'])==cycle),key=lambda x:int(x['batch_ns']))
                assert len(group)==int(group[0]['width'])
                rank=next(k for k,x in enumerate(group,1) if x['id']=='1')
                ar[min(rank,3)]+=1
        assert [ar[i] for i in (1,2,3)]==[[5,426,1],[34,371,27],[63,332,37]][i]
        for k,col in enumerate([MID,NAVY,WHITE]):
            x=i+(k-1)*.255
            a.bar(x,ar[k+1],.23,ec=INK,fc=col,hatch='///' if k==2 else None,lw=.65,label=None if i else ['1','2','3+'][k])
            a.text(x,ar[k+1]+9,str(ar[k+1]),fontsize=7,ha='center',va='bottom')
    a.grid(axis='y')
    a.set(xticks=range(3),xticklabels=['Pixel 8','Guest','Pixel 11'],ylim=(0,506),yticks=[0,100,200,300,400],ylabel='Groups')
    a.legend(ncol=3,loc='upper center',bbox_to_anchor=(.49,-.28),columnspacing=.9)
    counts=Counter(int(x['h']) for x in rows('cross/results/sync_deletions.csv') if x['phone']=='Pixel 11' and x['decision']=='D')
    assert sum(counts.values())==161 and counts[2]==42
    x=np.arange(1,8)
    y=np.cumsum([counts[j] for j in x])
    b.plot(x,y,drawstyle='steps-post',lw=1.2,color=TEAL,marker='o',ms=3.2)
    b.grid(axis='y')
    b.set(xlim=(.8,7.35),xticks=x,ylim=(-6,185),yticks=[0,40,80,120,160],ylabel='Certified deletions',xlabel='Maximum prefix examined')
    for k in (2,3,7):
        b.text(k-.05,y[k-1]+9,str(y[k-1]),fontsize=7.3,ha='right' if k==7 else 'center')
    finish(fig,'05-support')

def costs():
    fig,axes=plt.subplots(1,2,figsize=(4.8,1.93),sharex=True,sharey=True)
    fig.subplots_adjust(left=.219,right=.99,top=.82,bottom=.23,wspace=.12)
    for ax,site,name in zip(axes,['p8','p11'],['(a) Pixel 8','(b) Pixel 11']):
        p=rows(LAB/'results'/site/'pairs_ns.csv')
        assert len(p)==432
        ax.set_title(name,loc='left')
        ax.axvline(0,color=INK,ls=':',lw=.83)
        for y,(arm,ref) in enumerate([('plain','off'),('flag','plain'),('ram','off'),('sync','off'),('full','off')]):
            delta=np.array([(int(x[arm])-int(x[ref]))/1e6 for x in p])
            lo,med,hi=np.percentile(delta,[25,50,75])
            color=TEAL if y in (1,2) else NAVY
            ax.plot([lo,hi],[y,y],lw=2.6,solid_capstyle='butt',color=color)
            ax.plot(med,y,'o',ms=4,markeredgewidth=.9,markeredgecolor=color,markerfacecolor=WHITE)
            for session in ('1','2','3'):
                v=np.median([d for d,x in zip(delta,p) if x['session']==session])
                ax.plot(v,y+.225,'|',ms=3.1,color=RUST)
        ax.set(ylim=(4.6,-.44),xlim=(-2.4,7.6),xticks=[-2,0,2,4,6],yticks=range(5),
               yticklabels=['Batch vs. off','Flag vs. batch','RAM vs. off','Sync vs. off','Full vs. off'])
        ax.grid(axis='x')
        ax.set_xlabel('Paired difference (ms)')
    finish(fig,'06-cost')

def tickets():
    fig,(a,b)=plt.subplots(1,2,figsize=(4.8,2.26),gridspec_kw={'width_ratios':[1,1.15]})
    fig.subplots_adjust(left=.09,right=.991,bottom=.30,top=.845,wspace=.50)
    widths=[2,4,8]
    x=np.arange(3)
    mat=[]
    names=[]
    for j,(model,path) in enumerate([('Pixel 8','data/synchronous.csv'),
                                     ('Pixel 11','data/p11_synchronous.csv')]):
        data=rows(path)
        sessions=[]
        for w in widths:
            part=[r for r in data if r['mode']=='barrier' and int(r['width'])==w]
            assert Counter(int(r['session']) for r in part)=={1:20,2:20,3:20}
            sessions.append([sum(int(r['earliest_correct']) for r in part if int(r['session'])==s)
                             for s in (1,2,3)])
            rank=Counter(int(r['rank']) for r in part)
            assert rank[1]==sum(sessions[-1]) and max(rank)<=w
            mat.append([rank[k] if k<=w else np.nan for k in range(1,9)])
            names.append(f'P{(8,11)[j]} / {w}')
        rates=100*np.asarray(sessions)/20
        val=rates.mean(axis=1)
        pos=x+(j-.5)*.37
        a.bar(pos,val,.33,ec=INK,fc=MID if not j else WHITE,
              hatch=None if not j else '///',lw=.6,label=model)
        low,high=rates.min(axis=1),rates.max(axis=1)
        a.errorbar(pos,val,yerr=[val-low,high-val],fmt='none',ecolor=NAVY,
                   capsize=2.0,capthick=.9,elinewidth=1)
        for p,m,n in zip(pos,high,np.sum(sessions,axis=1)):
            a.annotate(str(int(n)),(p,m),xytext=(0,3),textcoords='offset points',
                       ha='center',va='bottom',fontsize=7.45)
    a.set(ylim=(0,109),xlim=(-.54,2.54),xticks=x,xticklabels=widths,yticks=[0,25,50,75,100])
    a.set_xlabel('Burst width',labelpad=2)
    a.set_ylabel('Correct guesses (%)',labelpad=2)
    a.set_title('(a) Earliest completion',loc='left')
    a.grid(axis='y')
    a.legend(loc='upper center',bbox_to_anchor=(.49,-.39),ncol=2,
             handlelength=1.25,handletextpad=.45,columnspacing=1.2)
    mat=np.array(mat)
    im=b.pcolormesh(np.arange(9)-.5,np.arange(7)-.5,np.ma.masked_invalid(mat),
                    cmap=DENSITY,vmin=0,vmax=50,shading='flat',rasterized=False)
    b.axvline(.5,color=RUST,ls=(0,(3,2)),lw=1)
    b.axhline(2.5,color=INK,lw=.75)
    b.set_xlim(-.5,7.5)
    b.set_ylim(5.5,-.5)
    for (i,j),v in np.ndenumerate(mat):
        b.text(j,i,'-' if np.isnan(v) else str(int(v)),color=WHITE if v>=28 else '#0a1721',
               va='center',ha='center',fontsize=7.55)
    b.set(xticks=np.arange(8),xticklabels=np.arange(1,9),yticks=np.arange(6),yticklabels=names)
    b.tick_params(axis='y',length=0)
    b.set_title('(b) First ticket: return rank',loc='left')
    b.set_xlabel('Completion rank',labelpad=2)
    box=b.get_position()
    cb=fig.colorbar(im,ax=b,orientation='horizontal',
                    cax=fig.add_axes([box.x0+.02,.088,box.width-.04,.038]),ticks=[0,10,20,30,40,50])
    cb.solids.set_rasterized(False)
    cb.ax.tick_params(labelsize=7,pad=1)
    finish(fig,'03-tickets')


if __name__=='__main__':
    tickets()
    trace()
    ranks()
    costs()
