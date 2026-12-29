"""Incremental monitoring VM. Profile fitting is limited to declared clean history."""
from collections import deque
from statistics import median
import math
from .compiler import CORE,FIELDS,OPS
from .data import number,require

UNKNOWN=2
FLOORS=dict(arrivals=1,published=1,latency=1,failures=.0002,cpu=.6,queue=1)
def validate_row(row,training=False):
    require(isinstance(row,dict) and set(row)<=FIELDS.keys(),"Unexpected measurement")
    for name in FIELDS:
        x=row.get(name)
        if x is None:
            require(not training or name not in CORE,"Training requires complete core history")
            continue
        require(0<=number(x)<=dict(failures=1,cpu=100).get(name,1e15),"Metric outside range")
        if FIELDS[name]=="count":require(int(x)==x,"Counters must be integral")
    return row

def scale(errors,minimum):
    center=median(errors)
    return center,max(minimum,1.4826*median(abs(d-center) for d in errors))

def response_fit(x,y):
    # Fit a local quadratic in log intake with a ridge on the degree-two term.
    xx=[v*v for v in x]
    u=sum(x)/len(x);v=sum(xx)/len(x);m=sum(y)/len(y)
    a,b=[z-u for z in x],[z-v for z in xx]
    def dot(a,b):return sum(k*l for k,l in zip(a,b))
    aa,ab,bb=dot(a,a)+.01,dot(a,b),dot(b,b)+.08
    ay,by=dot(a,y),dot(b,y)
    denom=aa*bb-ab*ab
    p=(ay*bb-by*ab)/denom
    q=(by*aa-ay*ab)/denom
    return (m-p*u-q*v,p,q)

class Profile:
    @staticmethod
    def response(name,y):
        return math.log1p(y) if name in ("latency","queue") else y
    def __init__(self,hist):
        require(len(hist)==192,"Supply 192 complete consecutive historical hours")
        for row in hist:validate_row(row,training=True)
        self.fields={}
        self.units=max(1,median(r['arrivals'] for r in hist))
        self.gap=scale([(r["arrivals"]-r["published"])/max(r["arrivals"],1,.02*self.units)
                        for r in hist],.004)
        load=[self.transform(r['arrivals']) for r in hist]
        for k in CORE:
            y=[r[k] for r in hist]
            mid=median(y)
            floor=max(FLOORS[k],.01*mid)
            hours=[median(y[j::24]) for j in range(24)]
            errors=[a-hours[i%24] for i,a in enumerate(y)]
            target=[self.response(k,a) for a in y]
            c,p,q=response_fit(load,target)
            deviations=[a-(c+l*(p+q*l)) for l,a in zip(load,target)]
            self.fields[k]=(hours,scale(y,floor),scale(errors,floor),
                            (c,p,q),scale(deviations,{"latency":.05,"queue":.10}.get(k,floor)))
    def transform(self,v):
        return math.log(.25+v/self.units)
    def get(self,op,name,t,x,arrivals):
        hours,(mid,spread),(bias,sigma),(c,p,q),(offset,noise)=self.fields[name]
        typical=hours[t%24]
        if op=="average": return mid
        if op=="hour":return typical
        if x is None:return None
        if op=="z":return (x-mid)/spread
        if op=="relative":return x/typical if typical else None
        if op=="season":return (x-typical-bias)/sigma
        if op=="demand":
            if arrivals is None:return None
            l=self.transform(arrivals)
            return (self.response(name,x)-(c+l*(p+q*l))-offset)/noise
        raise ValueError("Bad profile instruction")

def execute(tokens,leaves):
    stack=[]
    for t in tokens:
        if t>=0:stack.append(leaves[t])
        elif t==-3:stack[-1]=(1,0,2)[stack[-1]]
        else:
            b,a=stack.pop(),stack.pop()
            if t==-1:stack.append(0 if 0 in (a,b) else 1 if a==b==1 else UNKNOWN)
            elif t==-2:stack.append(1 if 1 in (a,b) else 0 if a==b==0 else UNKNOWN)
            else:raise ValueError("Bad instruction")
    if len(stack)!=1:raise ValueError("Unbalanced program")
    return stack[0]

class Monitor:
    """One state per component. Each call consumes one closed hourly bucket."""
    def __init__(self,plan,history):
        self.plan=plan
        self.profile=Profile(history)
        self.t=0
        self.windows={i:deque(maxlen=c.parameter) for i,c in enumerate(plan.cells) if c.op in ('mean','lag')}
        self.votes=[deque([UNKNOWN]*r.width,maxlen=r.width) for r in plan.rules]
        self.previous=None
        self.deps={}
        # Only time-invariant computations can be reused on an unchanged input.
        varying=set()
        for i,c in enumerate(plan.cells):
            if c.op in ('mean','lag','hour','relative','season') or varying.intersection(c.args):
                varying.add(i)
            for key in c.depends:self.deps.setdefault(key,set()).add(i)
        self.varying=varying
        self.last_values=[None]*len(plan.cells)
        self.last_leaves=[None]*len(plan.tests)
        self.last_terms=[None]*len(plan.rules)
        self.reads=[set(t for t in r.tokens if t>=0) for r in plan.rules]
        self.ncalc=0

    def _value(self,i,cell,vals,row):
        op,args,p=cell.op,cell.args,cell.parameter
        if op=="input":return row.get(p)
        if op=="literal":return p
        a=vals[args[0]]
        if op in ("mean","lag"):
            w=self.windows[i]
            old=w[0] if len(w)==p else None
            w.append(a)
            if op=="lag":return old
            return sum(w)/p if len(w)==p and None not in w else None
        if op in ("z","relative","demand","season","average","hour"):
            return self.profile.get(op,self.plan.cells[args[0]].parameter,self.t,a,row.get("arrivals"))
        if a is None:return None
        if op=="neg":return -a
        if op=="abs":return abs(a)
        b=vals[args[1]]
        if b is None:return None
        if op=="gap":
            mid,s=self.profile.gap
            return ((a-b)/max(a,1,.02*self.profile.units)-mid)/s
        if op=="add":return a+b
        if op=="sub":return a-b
        if op=="mul":return a*b
        if op=="div":return a/b if b else None
        raise ValueError("Invalid instruction")

    def step(self,row):
        validate_row(row)
        vals=self.last_values.copy()
        dirty=set(self.varying)
        if self.previous is None:dirty.update(range(len(vals)))
        else:
            for name,ids in self.deps.items():
                if row.get(name)!=self.previous.get(name):dirty.update(ids)
        for i in sorted(dirty):
            v=self._value(i,self.plan.cells[i],vals,row)
            vals[i]=v if v is None or (abs(v)<1e100 and math.isfinite(v)) else None
        self.ncalc+=len(dirty)
        leaves=self.last_leaves.copy()
        changed=set()
        for j,(a,op,b) in enumerate(self.plan.tests):
            if a in dirty or b in dirty:
                x,y=vals[a],vals[b]
                trit=UNKNOWN if x is None or y is None else int(OPS[op](x,y))
                if trit!=leaves[j]:changed.add(j)
                leaves[j]=trit
        decisions=[];fired=[]
        for i,r in enumerate(self.plan.rules):
            if self.reads[i].intersection(changed):
                self.last_terms[i]=execute(r.tokens,leaves)
            w=self.votes[i];w.append(self.last_terms[i])
            a=w.count(1)
            d=1 if a>=r.need else 0 if a+w.count(UNKNOWN)<r.need else UNKNOWN
            decisions.append(d)
            if d==1:fired.append(r.name)
        self.t+=1
        self.previous=dict(row)
        self.last_values=vals
        self.last_leaves=leaves
        return dict(leaves=leaves.copy(),decisions=decisions,fired=fired,values=vals.copy())
