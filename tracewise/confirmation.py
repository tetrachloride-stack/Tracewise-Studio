"""Policy transform for a clean history. Repeated statistical alerts need confirmation.
The source compiler remains unchanged. Its stack-machine programs are extended
with a per-rule configuration bit, fixed before the first monitored sample.
"""
from dataclasses import replace
from hashlib import sha256
from .compiler import Cell
from .monitor import Monitor
from .data import require

def transform(base):
    """Lower each eligible rule into disjoint quick and confirmed paths."""
    cells=list(base.cells);tests=list(base.tests);rules=[]
    literal=len(cells)
    cells.append(Cell("literal",(),1,"literal",()))
    for rule in base.rules:
        if rule.need!=1 or rule.width!=1 or rule.severity!="review" or set(rule.inputs)&{"age","deadline","bad_keys"}:
            rules.append(rule)
            continue
        bit=len(tests)
        tests.append((len(cells),"eq",literal))
        cells.append(Cell("historical_activation",(),rule.name,"scalar",()))
        rules.append(replace(rule,tokens=rule.tokens+(bit,-3,-1)))
        rules.append(replace(rule,name=rule.name+"_confirmed",tokens=rule.tokens+(bit,-1),need=2,width=3))
    require(len(tests)<=256 and len(rules)<=128 and len(set(r.name for r in rules))==len(rules),
            "Confirmation would exceed program limits or create overlapping names")
    return replace(base,cells=tuple(cells),tests=tuple(tests),rules=tuple(rules),
        version=base.version+"-confirm",fingerprint=sha256(("confirm-1:"+base.fingerprint).encode()).hexdigest())

class Confirmed(Monitor):
    """Estimate which rules activate in a known-healthy profile, then reset state."""
    def __init__(self,base,history):
        sim=Monitor(base,history)
        self.noisy={name for r in history for name in sim.step(r)['fired']}
        super().__init__(transform(base),history)

    def _value(self,i,cell,vals,row):
        if cell.op=='historical_activation':return int(cell.parameter in self.noisy)
        return super()._value(i,cell,vals,row)
