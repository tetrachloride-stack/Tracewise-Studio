"""Bounded, typed monitoring compiler. Input expressions are never executed."""
import ast, hashlib, json, operator, re
from dataclasses import dataclass,asdict
from pathlib import Path
from .data import load, number, require

FIELDS=dict(arrivals="count",published="count",latency="ms",failures="fraction",cpu="percent",
            queue="count",age="minutes",deadline="minutes",bad_keys="count")
CORE=tuple(FIELDS)[:6]
OPS={k:getattr(operator,k) for k in ('gt','ge','lt','le','eq','ne')}
CS={ast.Gt:"gt",ast.GtE:"ge",ast.Lt:"lt",ast.LtE:"le",ast.Eq:"eq",ast.NotEq:"ne"}
SPECIAL={"abs","mean","lag","z","hour","demand","relative","season","average","gap"}
NAME=re.compile("[a-z][a-z0-9_]{0,39}")
DEFAULT=Path(__file__).resolve().parents[1]/"policies"/"parcel.json"

@dataclass(frozen=True)
class Cell:
    op:str
    args:tuple
    parameter:object
    unit:str
    depends:tuple

@dataclass(frozen=True)
class Rule:
    name:str
    source:str
    tokens:tuple
    need:int
    width:int
    severity:str
    inputs:tuple

@dataclass(frozen=True)
class Plan:
    version:str
    fingerprint:str
    cells:tuple
    tests:tuple
    rules:tuple
    reused:int
    @property
    def programs(self):return [(r.tokens,r.need,r.width) for r in self.rules]
    def describe(self):
        return dict(format="tracewise-monitor-1",**asdict(self),
                    symbols={"-1":"AND","-2":"OR","-3":"NOT"},
                    scheduling={f:[r.name for r in self.rules if f in r.inputs] for f in FIELDS})

def read_plan(path=None):
    with Path(path or DEFAULT).open("rb") as f:data=f.read(65537)
    require(len(data)<=65536,"Policy exceeds 64 KiB")
    return compile_policy(load(data))

def parse(s):
    require(isinstance(s,str) and s.isascii() and 0<len(s)<=512,"Bad expression")
    try:t=ast.parse(s,mode='eval').body
    except (SyntaxError,ValueError,RecursionError):raise ValueError("Malformed expression") from None
    require(sum(1 for _ in ast.walk(t))<=128,"Expression too large")
    return t

def compile_policy(doc):
    require(isinstance(doc,dict) and set(doc)=={"version","let","rules"},"Expected version, let and rules")
    version,aliases,rules=doc["version"],doc["let"],doc["rules"]
    require(isinstance(version,str) and re.fullmatch(r"[A-Za-z0-9._-]{1,32}",version),"Bad version")
    require(isinstance(aliases,dict) and len(aliases)<=48 and isinstance(rules,list) and 1<=len(rules)<=64,"Policy size")
    defs={}
    for name,src in aliases.items():
        require(isinstance(name,str) and NAME.fullmatch(name) and name not in FIELDS and name not in SPECIAL,"Invalid alias")
        defs[name]=parse(src)
    cells=[];positions={};active=set();cache={};tests=[];out=[];seen=set();names=set();reused=0
    def emit(op,args=(),p=None,u="scalar"):
        nonlocal reused
        key=(op,args,p,u)
        if key in positions:
            reused+=1
            return positions[key]
        require(len(cells)<384,"Too many operations")
        depends={p} if op=="input" else {v for i in args for v in cells[i].depends}
        positions[key]=len(cells)
        cells.append(Cell(op,args,p,u,tuple(sorted(depends))))
        return len(cells)-1
    def compatible(a,b):
        x,y=cells[a].unit,cells[b].unit
        require(x==y or "literal" in (x,y),"Incompatible units")
        return y if x=="literal" else x
    def expr(t):
        nonlocal reused
        if isinstance(t,ast.Name):
            key=t.id
            if key in FIELDS:return emit("input",p=key,u=FIELDS[key])
            require(key in defs,"Unknown metric or alias")
            require(key not in active,"Cyclic alias")
            if key not in cache:
                active.add(key);cache[key]=expr(defs[key]);active.remove(key)
            else: reused+=1
            return cache[key]
        if isinstance(t,ast.Constant):return emit("literal",p=number(t.value),u="literal")
        if isinstance(t,ast.UnaryOp) and isinstance(t.op,ast.USub):
            a=expr(t.operand)
            if cells[a].op=="literal":return emit("literal",p=-cells[a].parameter,u="literal")
            return emit("neg",(a,),u=cells[a].unit)
        if isinstance(t,ast.BinOp) and type(t.op) in (ast.Add,ast.Sub,ast.Mult,ast.Div):
            a,b=expr(t.left),expr(t.right)
            op={ast.Add:"add",ast.Sub:"sub",ast.Mult:"mul",ast.Div:"div"}[type(t.op)]
            unit=compatible(a,b)
            if op=="mul":require("literal" in (cells[a].unit,cells[b].unit),"Multiply only by constants")
            if op=="div":
                require(cells[b].op!="literal" or cells[b].parameter!=0,"Division by zero")
                if cells[b].unit!="literal":unit="scalar"
            return emit(op,(a,b),u=unit)
        if isinstance(t,ast.Call) and isinstance(t.func,ast.Name) and not t.keywords:
            op=t.func.id
            if op=="gap":
                require(not t.args,"gap takes no arguments")
                return emit("gap",tuple(emit("input",p=k,u=FIELDS[k]) for k in ("arrivals","published")))
            require(op in SPECIAL and len(t.args)==(2 if op in ("mean","lag") else 1),"Bad function or arity")
            a=expr(t.args[0]);unit=cells[a].unit
            if op in ("mean","lag"):
                k=t.args[1]
                require(isinstance(k,ast.Constant) and type(k.value) is int and 1<=k.value<=96,"Bad window")
                return emit(op,(a,),k.value,unit)
            if op=="abs":return emit(op,(a,),u=unit)
            require(cells[a].op=="input" and cells[a].parameter in CORE,"Profiles require raw core metrics")
            deps=(a,emit("input",p="arrivals",u="count")) if op=="demand" else (a,)
            return emit(op,deps,u=unit if op in ("hour","average") else "scalar")
        raise ValueError("Unsupported numeric syntax")
    def boolean(t):
        nonlocal reused
        if isinstance(t,ast.BoolOp):
            parts=[boolean(x) for x in t.values]
            if isinstance(t.op,ast.And):bounds(parts)
            seq=parts[0]
            for more in parts[1:]:seq=seq+more+[-1 if isinstance(t.op,ast.And) else -2]
            return seq
        if isinstance(t,ast.UnaryOp) and isinstance(t.op,ast.Not):return boolean(t.operand)+[-3]
        require(isinstance(t,ast.Compare) and len(t.ops)==1 and type(t.ops[0]) in CS,"Expected comparison")
        a,b=expr(t.left),expr(t.comparators[0]);compatible(a,b)
        require(a!=b and (cells[a].depends or cells[b].depends),"Vacuous comparison")
        pred=(a,CS[type(t.ops[0])],b)
        if pred not in tests:tests.append(pred)
        else:reused+=1
        require(len(tests)<=256,"Too many comparisons")
        return [tests.index(pred)]
    def bounds(parts):
        ranges={}
        for part in parts:
            if len(part)!=1:continue
            a,op,b=tests[part[0]]
            if cells[a].op=="literal":
                a,b=b,a;op={"gt":"lt","lt":"gt","ge":"le","le":"ge","ne":"ne","eq":"eq"}[op]
            if cells[b].op!="literal":continue
            v=cells[b].parameter
            lo,hi,exc=ranges.get(a,((-float("inf"),False),(float("inf"),True),set()))
            if op in ("ge","gt","eq"):lo=max(lo,(v,op=="gt"))
            if op in ("le","lt","eq"):hi=min(hi,(v,op!="lt"))
            if op=="ne":exc.add(v)
            require(lo[0]<hi[0] or (lo[0]==hi[0] and not lo[1] and hi[1] and lo[0] not in exc),"Contradictory bounds")
            ranges[a]=(lo,hi,exc)
    for rule in rules:
        require(isinstance(rule,dict) and set(rule)=={"id","when","need","width","severity"},"Bad rule structure")
        key,need,width,level=(rule[k] for k in ("id","need","width","severity"))
        require(isinstance(key,str) and NAME.fullmatch(key) and key not in names,"Bad or duplicate rule ID")
        require(type(need) is int and type(width) is int and 1<=need<=width<=96,"Invalid persistence")
        require(level in ("review","urgent"),"Invalid severity")
        try: tokens=tuple(boolean(parse(rule["when"])))
        except RecursionError:raise ValueError("Expression nesting too deep") from None
        sig=(tokens,need,width)
        require(sig not in seen,"Duplicate rule")
        seen.add(sig);names.add(key)
        fields=sorted({f for i in tokens if i>=0 for v in tests[i][::2] for f in cells[v].depends})
        out.append(Rule(key,rule["when"],tokens,need,width,level,tuple(fields)))
    require(set(defs)==set(cache),"Unused alias")
    h=hashlib.sha256(json.dumps(doc,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()
    return Plan(version,h,tuple(cells),tuple(tests),tuple(out),reused)
