"""Read-only 0.9 telemetry detector. A lead is not an assertion of cause."""
import json
from collections import deque
from pathlib import Path
import numpy as np
from .detect08 import Detector,predict
from .forecast09 import Scorer
from .policy09 import decide,open_gate
from .verify09 import checked

def config(d,profile):
    name='scalar' if d==1 else 'server'
    full=json.loads(Path(__file__).with_name('choices09.json').read_bytes())[name]
    if profile not in full:raise ValueError('No such profile for this input type')
    return full[profile]

def project(h):
    center=np.median(h,axis=0)
    deviation=np.abs(h-center)
    scale=np.maximum.reduce([np.percentile(deviation,99,axis=0),deviation.max(0)*.05,np.full(h.shape[1],.01)])
    def reduce(x):
        z=np.abs(x-center)/scale
        return np.mean(np.partition(z,-3,axis=-1)[...,-3:],axis=-1)
    return reduce

def matrix(x):
    x=np.asarray(x,dtype=float)
    if (x.ndim!=2 or x.shape[1] not in [1,*range(3,129)] or len(x)<1 or len(x)>125000 or
        x.size>5000000 or not np.isfinite(x).all() or np.abs(x).max()>=1e12):
        raise ValueError('Use 1 or 3-128 finite numeric columns, at most 125000 rows and 5M values')
    return x

def parts(p):
    return [r[0] for r in [p['first'],p['second']] if r]

def replay(history,samples,seconds=60,profile='v09',lean='required',external=None):
    """Yield investigations after causal scoring and the requested validation."""
    h,x=matrix(history),matrix(samples)
    if x.shape[1]!=h.shape[1] or len(h)<128 or not 1<=seconds<=31536000:
        raise ValueError('Check cadence, column order and history length')
    d=h.shape[1]
    p=config(d,profile)
    if d>1 and len(h)<192:raise ValueError('Supply at least 192 rows of server history')
    if d>1:
        fn=project(h)
        warm=min(2048,len(h))
        y=fn(np.vstack([h[-warm:],x]))
    else:
        warm=len(h)
        y=np.r_[h[:,0],x[:,0]]
    scores={};rank=None;reasons={}
    for a in parts(p):
        if a=='v08':
            start=0 if d==1 else warm-192
            s=np.zeros(len(x))
            if len(y)-start>192:
                idx,_,detail=predict(y[start:].tolist(),seconds)
                for i,row in zip(idx,detail['alerts']):
                    j=i+start-warm
                    if j>=0:
                        s[j]=1
                        reasons[j]=row['fired']
            scores[a]=s
        elif a=='scalar16':
            from .detect16 import signals
            s, sources = signals(y, seconds)
            scores[a] = s[warm:]
            for j in np.flatnonzero(scores[a]):
                reasons[int(j)] = [name for name, active in sources if active[int(j) + warm]]
        elif a=='safari':
            from bench09.safari import scores as lwcc
            scores[a]=lwcc(y,warm)[warm:]
        elif a in ('art','past'):
            if external is None:raise ValueError('Provide separately generated historical-range ARTime scores')
            s=np.asarray(external,dtype=float)
            if s.shape!=(len(x),) or not np.isfinite(s).all() or (s<0).any() or (s>1).any():
                raise ValueError('Expected one external score in [0,1] per observation')
            scores[a]=s
        else:
            scores[a],rank=Scorer(h,a).score(x)
    cert=checked([(scores,p)],lean)
    alerts=decide(scores,p)
    for t in alerts:
        i=int(t)
        rules=[dict(index=j,conditions=reasons[j]) for j in range(max(0,i-7),i+1) if j in reasons]
        yield dict(kind='investigate',version='1.6.0' if profile=='v16' else '0.9.0',profile=profile,index=i,elapsed_seconds=i*seconds,
                   scores={a:float(v[i]) for a,v in scores.items()},prior_signals=rules,
                   metric_candidates=([1] if d==1 else rank[i].tolist() if rank is not None else []),
                   rule=p,verification=cert,confirmed=False)

class LiveServer:
    """Bounded trailing state for immediate 0.9 server alerts. One instance per machine.
    For verified replay of the whole stream use replay(). The step API does not launch Lean.
    """
    def __init__(self,history,seconds=60,profile='v09'):
        h=matrix(history)
        if h.shape[1]<3 or len(h)<192 or not 1<=seconds<=31536000:raise ValueError('Invalid server history')
        if profile not in ('v09','sensitive','cnn','pca','v08'):raise ValueError(profile)
        self.profile=profile
        self.rule=config(h.shape[1],profile)
        self.seconds=seconds
        self.d=h.shape[1]
        self.project=project(h)
        self.prev=Detector(self.project(h[-192:]).tolist(),seconds)
        self.i=0
        self.flags=[deque(maxlen=8),deque(maxlen=8)]
        self.seen=[deque(maxlen=8),deque(maxlen=8)]
        self.silent=10**6
        self.arm=next((a for a in parts(self.rule) if a in ('cnn','pca')),None)
        if self.arm:
            s=self.s=Scorer(h,self.arm)
            self.past=deque(s.hist,maxlen=8)
            self.den=np.maximum(np.quantile(s.cal,.985,axis=0),.12)
            ref=s.cal/self.den
            raw=.7*ref.max(1)+.3*np.sqrt(np.mean(ref**2,axis=1))
            self.floor=max(.1,np.quantile(raw,.99))
            self.values=deque(raw[-512:],maxlen=512)
    def step(self,row):
        x=np.asarray(row,dtype=float)
        if x.shape!=(self.d,) or not np.isfinite(x).all() or np.abs(x).max()>=1e12:
            raise ValueError('Invalid measurement. State unchanged.')
        obs=self.prev.step(float(self.project(x)))
        scores={'v08':float(obs['start'])}
        leaders=[]
        if self.arm:
            s=self.s
            v=(x-s.c)/s.s
            e=s.model.errors(np.vstack([*self.past,v]))[0]/self.den
            self.past.append(v)
            raw=.7*e.max()+.3*np.sqrt(np.mean(e**2))
            if self.i%64==0:self.ref=max(self.floor,np.quantile(self.values,.965))
            self.values.append(raw)
            scores[self.arm]=float(raw/self.ref)
            leaders=(np.argsort(-e,kind='stable')[:3]+1).tolist()
        p=self.rule
        votes=[False,False]
        for j,r in enumerate((p['first'],p['second'])):
            if not r:continue
            a,t,k=r
            self.flags[j].append(scores[a]>t)
            votes[j]=sum(list(self.flags[j])[-(k+1 if k>1 else 1):])>=k
            self.seen[j].append(votes[j])
        gate=open_gate(*votes,any(self.seen[0]),any(self.seen[1]),True,p['mode'])
        fresh=gate and self.silent>=p['quiet']
        self.silent=0 if gate else self.silent+1
        self.i+=1
        if not fresh:return None
        return dict(kind='investigate',version='0.9.0',profile=self.profile,index=self.i-1,
            elapsed_seconds=(self.i-1)*self.seconds,metric_candidates=leaders,scores=scores,
            verification={'formal':False},confirmed=False)

