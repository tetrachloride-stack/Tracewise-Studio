"""Causal per-metric compilation, execution and replay. No dataset or label imports."""
from collections import deque
from dataclasses import dataclass, asdict
import hashlib, json, math
import numpy as np
from .data import number, require
from .monitor import execute

# Columns produced by the numerical frontend are the trusted Lean boundary.
LEAVES=('tail','novel','high','low','cusum','persistent','split','unexpected_zero','unchanged','variable','observed')
RULES=(
    ('extreme',(0,1,-1),1,1),
    ('high',(2,),4,5),
    ('low',(3,),4,5),
    ('drift',(4,5,-1),1,1),
    ('change',(6,5,-1),1,1),
    ('outage',(7,),3,3),
    ('flat',(8,9,-1),8,8),
)
PROGRAMS=tuple((code,k,w) for _,code,k,w in RULES)
WARM=192
REFRESH=96
MAXH=10080

@dataclass(frozen=True)
class Plan:
    mode:str
    n:int
    period:int
    lift:float
    center:float
    sigma:float
    lower:float
    upper:float
    floor:float
    ceiling:float
    local_low:float
    local_high:float
    cusum_limit:float
    split_limit:float
    sustained_limit:float
    z_bias:float
    variable:bool
    positive:bool
    quiet:int
    phases:tuple

    def digest(self):
        data=json.dumps(asdict(self),sort_keys=True,separators=(',',':'),allow_nan=False)
        return hashlib.sha256(data.encode()).hexdigest()[:16]

def _season(x,cadence):
    # Compare candidate phase medians to a constant on a later validation prefix.
    # No use of the current reading or test outcomes for profile selection.
    daily=round(86400/cadence) if cadence else 0
    candidates={v for v in (daily,daily*7,12,24,48,96,168) if 4<=v<=2016 and 4*v<=len(x)}
    best=0; gain=0.
    for period in sorted(candidates):
        reps=min(len(x)//period,8)
        a=x[-reps*period:].reshape(reps,period)
        first=a[:-1]
        model=np.median(first,axis=0)
        base=np.mean(np.abs(a[-1]-np.median(first)))
        if base<1e-12:continue
        skill=1-float(np.mean(np.abs(a[-1]-model))/base)
        if skill>max(.27,gain+.03):
            best=period;gain=skill
    return best,gain

def _avg(x,w):
    c=np.empty(len(x)+1)
    c[0]=0.
    np.cumsum(x,out=c[1:])
    return (c[w:]-c[:-w])/w

def compile_metric(history,cadence=0,period_hint=None):
    require(type(cadence) in (int,float) and math.isfinite(cadence) and (cadence==0 or 1<=cadence<=31536000),'Invalid cadence seconds')
    x=np.asarray(history,dtype=np.float64)
    require(x.ndim==1 and WARM<=len(x)<=MAXH and np.isfinite(x).all() and np.abs(x).max()<1e18,'Invalid fit history')
    period,gain=_season(x,cadence) if period_hint is None else period_hint
    require(type(period) is int and (period==0 or 4<=period<=min(2016,len(x)//4)),'Invalid period')
    raw=x[-2016:]
    offset=max(.005*abs(float(np.median(raw))),1e-12)
    positive=bool(np.mean(raw>0)>.995)
    variable=bool(len(np.unique(raw))>.80*len(raw))
    phase=()
    if period:
        cycles=min(8,len(x)//period)
        p=np.median(x[-period*cycles:].reshape(cycles,period),axis=0)
        phase=tuple(map(float,p))
        raw=raw-p[np.arange(-len(raw),0)%period]
    q=np.quantile(raw,[.001,.01,.05,.5,.95,.99,.999])
    a,b,c,m,d,e,f=map(float,q)
    sigma=max(1.4826*float(np.median(np.abs(raw-m))),offset)
    sparse=(e==m or b==m)
    # Robust novelty must be surprising on both the slow and fast reference.
    high=max(m+6*sigma,e+.85*(e-m),f+.15*(f-d))
    low=min(m-6*sigma,b-.85*(m-b),a-.15*(c-a))
    if e==m: high=max(high,float(np.max(raw)))
    if b==m: low=min(low,float(np.min(raw)))
    short=raw[-192:]
    short_low,mid,short_high=map(float,np.quantile(short,[.01,.5,.99]))
    short_scale=max(1.4826*float(np.median(np.abs(short-mid))),offset)
    # Calibrate the change thresholds against recent correlated fluctuations.
    den=np.where(raw>=m,max(sigma,(e-m)/3),max(sigma,(m-b)/3))
    z=np.clip((raw-m)/den,-4.,4.)
    bias=float(z.mean())
    z=z-bias
    means=_avg(z,8)
    slow=_avg(z,16)
    drift=max(18.,(float(np.quantile(np.abs(slow),.995))+.3)*16)
    split=max(2.4,1.35*float(np.quantile(np.abs(means[8:]-means[:-8]),.995)))
    burst=(e-m>5*sigma or m-b>5*sigma)
    mode='seasonal' if period else 'sparse' if sparse else 'bursty' if burst else 'level'
    quiet=12 if burst or sparse else 6
    return Plan(mode,len(x),period,float(gain),m,sigma,min(b,m-2.5*sigma),max(e,m+2.5*sigma),
                low,high,min(short_low,mid-3*short_scale),max(short_high,mid+3*short_scale),
                drift,split,max(1.5,float(np.quantile(np.abs(means),.999))*1.08),bias,
                variable,positive,quiet,phase)

def open_signal(observed,active,ready):
    return observed and active and ready

class Detector:
    """One instance per regular stream. Missing observations reset calibration."""
    def __init__(self,history,cadence=0):
        require(WARM<=len(history)<=MAXH,'Need 192 to 10080 historical samples')
        self.history=deque((float(number(x)) for x in history),maxlen=MAXH)
        self.cadence=cadence
        require(type(cadence) in (int,float) and math.isfinite(cadence) and (cadence==0 or 1<=cadence<=31536000),'Bad cadence')
        self.reset()
        self.fit()

    def reset(self):
        self.n=0
        self.up=self.down=0.
        self.window=deque(maxlen=32)
        self.votes=[deque([2]*w,maxlen=w) for _,k,w in PROGRAMS]
        self.age=0
        self.silent=1000
        self.plan=None
        self.season=None

    def fit(self):
        # Re-select model every 384 samples; between selections refresh only levels.
        if self.n%384==0 or self.season is None:
            self.season=_season(np.asarray(self.history,dtype=float),self.cadence) if self.cadence else None
        self.plan=compile_metric(self.history,self.cadence,self.season)
        if self.season is None:self.season=(self.plan.period,self.plan.lift)
        self.plan_id=self.plan.digest()
        self.up=self.down=0.
        self.window.clear()
        self.age=0

    def step(self,value):
        if value is None:
            votes=self.votes
            self.history.clear();self.reset()
            self.votes=votes
        else:value=float(number(value))
        if self.plan is None:
            if value is not None:
                self.history.append(value)
                if len(self.history)>=WARM:self.fit()
            # Keep trits aligned with the verifier across missing blocks.
            return self._vote([2]*10+[0],None,None)
        if self.age>=REFRESH:self.fit()
        p=self.plan
        expected=p.phases[self.age%p.period] if p.period else 0.
        r=value-expected
        score=(r-p.center)/p.sigma
        den=max(p.sigma,(p.upper-p.center)/3 if score>=0 else (p.center-p.lower)/3)
        z=min(4.,max(-4.,(r-p.center)/den))-p.z_bias
        self.window.append(z)
        # Two-sided, bounded CUSUM with allowance, plus an independent
        # adjacent-window change point contrast. No update sees a future tick.
        self.up=min(p.cusum_limit+8,max(0.,self.up+z-.7))
        self.down=min(p.cusum_limit+8,max(0.,self.down-z-.7))
        tail=(r>p.ceiling or r<p.floor)
        novel=(r>p.local_high or r<p.local_low)
        high,low=r>p.upper,r<p.lower
        split=persist=False
        if len(self.window)>=16:
            w=list(self.window)
            cur=sum(w[-8:])/8.
            prior=sum(w[-16:-8])/8.
            persist=abs(cur)>p.sustained_limit and cur*z>0 and abs(z)>1.
            split=abs(cur-prior)>p.split_limit and (cur-prior)*cur>0
        leaves=list(map(int,(tail,novel,high,low,max(self.up,self.down)>p.cusum_limit,
                             persist,split,p.positive and value==0,value==self.history[-1],p.variable,True)))
        result=self._vote(leaves,score,expected+p.center)
        self.age+=1;self.n+=1
        self.history.append(value)
        return result

    def _vote(self,leaves,score,expected):
        decisions=[]
        for hist,(ops,k,w) in zip(self.votes,PROGRAMS):
            hist.append(execute(ops,leaves))
            n=hist.count(1)
            decisions.append(1 if n>=k else 0 if hist.count(0)>w-k else 2)
        fired=[rule[0] for rule,bit in zip(RULES,decisions) if bit==1] if leaves[-1] else []
        fresh=open_signal(bool(leaves[-1]),bool(fired),bool(self.plan and self.silent>=self.plan.quiet))
        self.silent=0 if fired else min(self.silent+1,1000)
        return dict(leaves=leaves,decisions=decisions,fired=fired,start=fresh,score=score,
                    expected=expected,policy=self.plan_id if self.plan else None,
                    mode=self.plan.mode if self.plan else 'warming')

def predict(values,cadence=0,trace=False):
    require(len(values)>WARM,'No evaluation samples')
    vm=Detector(values[:WARM],cadence)
    starts=[];plans={};frames=[];answers=[];examples=[]
    for i,v in enumerate(values[WARM:],WARM):
        row=vm.step(v)
        if trace:
            frames.append(row['leaves']);answers.append(row['decisions'])
        if row['start']:
            starts.append(i)
            examples.append({k:row[k] for k in ('policy','mode','fired','score','expected')})
        if vm.age==1 and vm.plan:
            plans[i]=dict(id=vm.plan_id,mode=vm.plan.mode,period=vm.plan.period,lift=round(vm.plan.lift,4))
    return starts,(frames,answers),dict(plans=plans,alerts=examples)

