"""Causal release policies. Time is measured in completed observations."""
import numpy as np
def recent(bits,width):
    if width==1:return bits
    sums=np.cumsum(bits,dtype=np.int32)
    sums[width:]-=sums[:-width]
    return sums

def evidence(scores,params):
    arm,cut,k=params
    a=scores[arm]>cut
    return a if k==1 else recent(a,k+1)>=k

def group(active,quiet):
    """Open only after quiet completed ticks. Persistent evidence stays one incident."""
    pos=np.flatnonzero(active)
    if not len(pos) or quiet==0:return pos
    return pos[np.r_[True,np.diff(pos)>quiet]]

def combine(a,b,mode):
    if mode=='solo':return a
    if mode=='or':return a|b
    if mode=='confirm':return a & (recent(b,8)>0)
    if mode=='both':return (a & (recent(b,8)>0)) | (b & (recent(a,8)>0))
    raise ValueError('Unknown policy')

def decide(scores,policy):
    a=evidence(scores,policy['first'])
    b=evidence(scores,policy['second']) if policy.get('second') else None
    return group(combine(a,b,policy['mode']),policy['quiet'])

def open_gate(a,b,seen_a,seen_b,ready,mode):
    active={'solo':a,'or':a or b,'confirm':a and seen_b,
            'both':(a and seen_b) or (b and seen_a)}[mode]
    return bool(active and ready)

