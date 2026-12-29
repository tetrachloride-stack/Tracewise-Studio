"""A separate, causal one-channel frontend to the existing Boolean machine.
No parcel measurements are synthesized. Windows and widths are in samples.
"""
import ast
from collections import deque
from statistics import median
from .compiler import parse
from .data import number,require
from .monitor import execute
from .monitor_lean import verify

PREDICATES=('spike','drop','upper','lower','zero','stuck','variable')
RULES=(
    ('extreme','spike or drop',1,1),
    ('sustained_high','upper',5,6),
    ('sustained_low','lower',5,6),
    ('outage','zero',3,3),
    ('flat','variable and stuck',8,8),
)
def compile_expr(text):
    def lower(node):
        if isinstance(node,ast.Name) and node.id in PREDICATES:
            return [PREDICATES.index(node.id)]
        if isinstance(node,ast.UnaryOp) and isinstance(node.op,ast.Not):
            return lower(node.operand)+[-3]
        if isinstance(node,ast.BoolOp):
            out=lower(node.values[0])
            for child in node.values[1:]:out+=lower(child)+[-1 if isinstance(node.op,ast.And) else -2]
            return out
        raise ValueError("Unsupported scalar condition")
    return tuple(lower(parse(text)))
PROGRAMS=tuple((compile_expr(ex),k,w) for name,ex,k,w in RULES)

def band(values):
    """An outer envelope for spikes and an inner band for persistent changes."""
    x=sorted(values)
    m=median(x)
    def q(p):
        f=(len(x)-1)*p;i=int(f)
        return x[i]+(f-i)*(x[i+1]-x[i])
    spread=max(1.4826*median([abs(v-m) for v in x]),abs(m)*.005,1e-12)
    lo,hi=q(.01),q(.99)
    # Protect heavy tails. For zero-dominated counters also require that a
    # single reading breaks the preceding range. There is no series-ID logic.
    high=max(hi+.75*(hi-m),m+6*spread)
    low=min(lo-.75*(m-lo),m-6*spread)
    if hi==m:high=max(high,x[-1])
    if lo==m:low=min(low,x[0])
    return (high,low,max(hi,m+2*spread),min(lo,m-2*spread),lo>0,len(set(x))>len(x)*.8)

class Scalar:
    def __init__(self,history,limit=192):
        require(len(history)==192 and limit in (192,2016),"Supply exactly 192 initial samples")
        self.hist=deque([number(x) for x in history],maxlen=limit)
        self.votes=[deque([2]*w,maxlen=w) for code,k,w in PROGRAMS]
        self.n=0
    def step(self,value):
        v=number(value)
        if self.n%48==0:self.limits=band(self.hist)
        high,low,hi,lo,pos,variable=self.limits
        leaves=list(map(int,(v>high,v<low,v>hi,v<lo,pos and v==0,v==self.hist[-1],variable)))
        decisions=[]
        for hist,(code,k,w) in zip(self.votes,PROGRAMS):
            hist.append(execute(code,leaves))
            decisions.append(1 if hist.count(1)>=k else 0 if hist.count(0)>w-k else 2)
        self.n+=1;self.hist.append(v)
        return leaves,decisions

def replay(series,limit=192,lean="required"):
    traces=[]
    for y in series:
        require(len(y)>192,"Not enough data")
        vm=Scalar(y[:192],limit)
        pairs=[vm.step(v) for v in y[192:]]
        traces.append(tuple(map(list,zip(*pairs))))
    return traces,verify(PROGRAMS,traces,mode=lean)
