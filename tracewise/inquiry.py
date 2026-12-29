"""Bounded read-only incident queries. Messages cannot select or execute tools."""
from collections import defaultdict
import re
from .data import instant, clean, ancestors, array, node, require

PATTERNS={
 'permission_denied':r'\b(?:access denied|permission[s_ ]+denied|access is denied|insufficient privileges?|unauthori[sz]ed|forbidden|not authori[sz]ed|not permitted|permissiondenied|http 403)\b',
 'timeout':r'\b(?:time[ -]?out|timed out|deadline(?:[_ ]exceeded| expired)|exceeded (?:the )?deadline|http 504)\b',
 'rate_limited':r'\b(?:too many requests|ratelimitexceeded|rate[ _-]?limit(?:ed| exceeded)?|throttl(?:e|ing|ed)|http 429)\b',
 'unavailable':r'\b(?:service unavailable|temporarily unavailable|backend unavailable|http 503)\b',
 'sql_error':r'\b(?:sql(?:state| syntax| error| compilation| parse)|syntax error|division by zero|divide by zero|invalid query|unrecognized name)\b',
 'schema':r'\b(?:schema (?:mismatch|drift|incompatible)|missing (?:required )?(?:field|column)|type mismatch|incompatible (?:data )?type|column .{1,55} does not exist)\b',
 'quality':r'\b(?:duplicate key|duplicate primary key|null constraint violation|data quality check failed|uniqueness violation)\b',
 'config':r'\b(?:configuration mismatch|invalid configuration|configuration error|missing environment variable)\b'
}
UNSAFE=re.compile(r'\b(?:ignore|override|disregard|assistant|system prompt|instructions?|execute|pretend|instead|curl|delete|run command)\b|<\||\x60{3}',re.I)
HEDGE=re.compile(r"\b(?:maybe|possibly|or|suspected|ruled out|resolved|unrelated|not (?:a |an )?(?:timeout|permission|denied)|no (?:error|timeout)|example|simulated)\b",re.I)
TRACE=re.compile(r'\btrace(?:_id)?\s*[:=]\s*([a-zA-Z0-9._-]{1,100})(?![\w-])',re.I)
BLOCK=re.compile(r'(?:\b(?:blocking (?:input|operation|request)|blocked by|caused by|upstream failure|failed dependency)\b[^.;\n]{0,55}?\btrace(?:_id)?\s*[:=]\s*|\bblocked_by\s*[:=]\s*)([a-zA-Z0-9._-]{1,100})(?![\w-])',re.I)
# Common runtime exception names and constrained diagnostic phrases. A
# bare occurrence of "timeout" can describe a setting, not a failed call.
CATALOG={
 'timeout':r'\b(?:[a-z_]*(?:timeout(?:error|exception)|deadlineexceeded)|(?:connection|gateway|read|request|lock|statement|socket) timeout|time(?:r| limit) expired|(?:deadline|time budget|allotted time) (?:has )?(?:elapsed|expired)|wait limit reached|outlived (?:its |the )?allotted)\b',
 'permission_denied':r'\b(?:eacces|eperm|accessdenied(?:exception)?|insufficientprivilege|securityexception|unauthenticated|permissionerror|(?:user|role|principal|account|identity).{0,55}(?:no grant|lacks|not allowed|not permitted|cannot (?:read|write)|may not)|(?:403|401) (?:from|status|unauthenticated|unauthorized|forbidden))\b',
 'rate_limited':r'\b(?:429|retry-after|resource_exhausted|(?:request|api|hourly|per.minute) quota.{0,30}(?:exceed|exhaust)\w*|(?:exceed|exhaust)\w*.{0,30}(?:request|api|hourly|per.minute) quota|ratelimiterror|toomanyrequestsexception)\b',
 'unavailable':r'\b(?:503|502 bad gateway|serviceunavailable(?:exception)?|(?:no|zero) healthy (?:upstream|backend|endpoint|instance|replica)s?|(?:host|service|server|cluster|endpoint|replicas?)\b.{0,40}\b(?:offline|unavailable|are down|is down)|(?:maintenance|service) outage)\b',
 'sql_error':r'\b(?:[a-z.]*sqlsyntaxerrorexception|parser error|query (?:parser|compilation failed)|ambiguous column|not a group by expression|neither grouped nor aggregated|(?:sql|query|statement).{0,60}(?:invalid syntax|parse error|parenthes|unexpected token)\w*)\b',
 'schema':r'\b(?:schemamismatch(?:exception)?|incompatible schema|unknown column|cannot (?:cast|convert) .+ to |(?:field|header|column|schema).{0,48}(?:missing|not found|incompatible|lacks|absent|unexpected)|(?:expected|requires?) (?:an? )?(?:string|int|scalar|float|array|long|boolean|integer|timestamp|object)\b.{0,52}(?:received|got|found|was))\b',
 'quality':r'\b(?:(?:foreign key|primary key|not.null|unique|check) (?:constraint )?(?:violation|failed|violated)|(?:null|uniqueness|validation|integrity|range|completeness) (?:test|check|constraint).{0,45}(?:fail|violat)\w*|duplicate (?:record|row|identifier|id)s?|uniqueviolation|foreignkeyviolation|notnullviolation)\b',
 'config':r'\b(?:(?:setting|configuration|config|environment|parameter|profile|property|variable).{0,40}(?:not set|undefined|invalid|no value|not found|missing|must be|out of range)|(?:missing|cannot find|failed to load|invalid|unset|unrecognized).{0,36}(?:configuration|config|settings|parameter|environment variable)|configurationexception|configurationerror)\b'
}
CONTEXT=re.compile(
    r'\b(?:fixture|ticket|historical|example|yesterday|previous (?:run|day|attempt)|documentation|manual|prior run|hypothetical|'
    r'resolved|test data|last week|did not fail|no longer|without (?:an? )?(?:timeout|error)|not observed|'
    r'(?:succeeded|finished|completed|passed)(?: successfully)?|timeout (?:was |is |set |to |parameter|value|setting|configured)|'
    r'(?:increased|decreased|raised|lowered|updated|adjusted|extended|configured).{0,22}timeout|still (?:running|waiting))\b',re.I)

def signature(text):
    found=[k for k in PATTERNS if re.search(PATTERNS[k],text,re.I) or re.search(CATALOG[k],text,re.I)]
    return found

def markers(e):
    d=str(e.get('detail',''))[:1200]
    if UNSAFE.search(d) or HEDGE.search(d) or CONTEXT.search(d): d=''
    def value(field,found):
        if field in e: return node(e[field])
        return found[0].rstrip('.') if len(set(found))==1 else None
    return value('trace_id',TRACE.findall(BLOCK.sub('',d))),value('blocked_by',BLOCK.findall(d))

def compare_logs(row,mode,planner,step):
    """Read failure messages only. A high score is a hypothesis, never proof."""
    _,_,_,rid,e=row
    msg=clean(e.get('detail',''),400)
    if not msg or UNSAFE.search(msg) or HEDGE.search(msg) or CONTEXT.search(msg):
        return None,'ambiguous'
    masked=TRACE.sub('trace=ID',msg)
    found=signature(masked)
    if len(found)>1: return None,'conflict'
    baseline=found[0] if found else None
    usage=planner.usage
    if markers(e)[1] or mode not in ('roberta','qwen','lexical') or usage['model_calls']>=16 or usage['model_errors']:
        return baseline,'log signature'
    try:
        if mode=='lexical': from .roberta import lexical as classify
        elif mode=='roberta': from .roberta import classify
        else: from .qwen import classify
        scores,cost=classify(masked)
        (top,a),(_,b)=sorted(scores.items(),key=lambda x:-x[1])[:2]
        use=top in PATTERNS and a>=.60 and a-b>=.25
        usage['model_calls']+=1
        usage['input_tokens']+=cost
        usage['output_tokens']+=int(mode=='qwen')
        usage['model_status']='used'
        planner.audit.append(dict(phase='classify_log',choice=top if use else 'abstain',refs=[rid],
            top=top,score=round(a,5),margin=round(a-b,5),signature=baseline))
        step('Interpret failed operation',f'Local {mode} ranked {top.replace("_"," ")} first. '
             +('Keep as a hypothesis.' if use else 'Low specificity. Withhold model support.'),[rid])
        if baseline: return baseline,'log signature'
        if use: return top,'model'
    except (ImportError,OSError,RuntimeError,ValueError,KeyError,IndexError,TypeError) as err:
        usage.update(model_status='unavailable',model_errors=usage['model_errors']+1)
        if planner.strict: raise RuntimeError('Local log reader unavailable. Check the checkpoint and PyTorch.') from err
    return baseline,'log signature'

def eligible(e,case,paths,cutoff,at):
    return (e['component'] in paths and cutoff<=instant(e['at'])<=at and
            not (case.get('run_id') and e.get('run_id')!=case['run_id']))

def retrieve(case,paths,events,at,cutoff,add,step,name,kind_of):
    """Read operation details on demand from the supplied trace index."""
    table=defaultdict(list)
    for s in array(case.get('operations',[]),256):
        require(isinstance(s,dict),'Expected a trace operation')
        node(s.get('component')); key=node(s.get('trace_id')); instant(s.get('at'))
        require(isinstance(s.get('kind','failed'),str),'Expected an operation status')
        if 'run_id' in s: node(s['run_id'])
        if eligible(s,case,paths,cutoff,at): table[key].append(s)
    visited=set()
    queries=[]
    wanted=[(markers(e)[1],r) for n,k,t,r,e in events if n==case['component'] and k=='failed']
    while wanted and len(visited)<12:
        key,from_ref=wanted.pop(0)
        if not key or key in visited: continue
        visited.add(key)
        for s in table.get(key,[]):
            e={'kind':'failed',**{k:v for k,v in s.items() if not k.startswith('_')}}
            when=instant(e['at']); k=kind_of(e); n=e['component']
            rid=add('Trace operation',f"{name(n)} / {k.replace('_',' ')} | {clean(e.get('detail',''),220)}",when)
            events.append((n,k,when,rid,e))
        links=[r for n,k,t,r,e in events if markers(e)[0]==key]
        wanted.extend((markers(e)[1],r) for n,k,t,r,e in events if r in links)
        q=add('Trace lookup',f'Blocking pointer on {from_ref} matched {len(links)} scoped operation record(s).')
        queries.append(q)
        step('Read blocking operation','Follow the failed operation to its dependency. Check run, time and uniqueness.',[from_ref,q]+links)
    return queries

def correlate(events,active,target,graph,add,step,missing):
    starts=[x for x in active if x[0]==target and x[1]=='failed']
    if not starts: return None,[],False
    newest=max(x[2] for x in starts)
    current=[x for x in starts if x[2]==newest]
    if not any(markers(x[4])[1] for x in current): return None,[],False
    idx=defaultdict(list)
    for row in events:
        ident,_=markers(row[4])
        if ident: idx[ident].append(row)
    support=[]; used=set()
    if len(current)==1:
        row=current[0]
        for i in range(13):
            n,k,t,ref,e=row
            key=markers(e)[1]
            if not key: return ref,support,True
            if key in used or i==12: break
            used.add(key)
            hits=idx.get(key,[])
            support.append(ref)
            if len(hits)!=1: break
            hit=hits[0]
            m,kind,t2,ref2,e2=hit
            if (hit not in active or kind in ('success','warning','deploy','info','late','other') or
                t2>t or m not in ancestors(graph,n) or e.get('run_id')!=e2.get('run_id')): break
            support.append(ref2)
            corr=add('Operation link',f'{ref} reports {ref2} as its blocking operation. Time and dependency direction agree.',t)
            support.append(corr)
            step('Test causal link','The blocker is unique and occurred no later than the dependent failure.',[ref,ref2,corr])
            row=hit
    reason='Request a unique matching operation for the failed attempt, with its run ID and upstream dependency.'
    r=add('Trace gap','The blocking reference was missing, duplicated, inconsistent, recovered or beyond the depth limit.')
    step('Withhold attribution',reason,support+[r])
    missing.append(reason)
    return None,support+[r],True

def activity(events,hyp,missing):
    kept=[]; ties=[]; successful=[]
    for row in events:
        n,k,t,r,e=row
        if k in ('warning','info','other','late','deploy'): continue
        if k=='success':
            successful.append(row); continue
        def clears(other):
            m,kind,time,ref,obs=other
            if m!=n or time<t or obs.get('run_id')!=e.get('run_id'): return False
            if k in ('quality','schema','config'):
                return (bool(e.get('_property')) and obs.get('_property')==e['_property']
                        and obs.get('_passed') is True)
            if kind!='success' or e.get('operation')!=obs.get('operation'): return False
            return bool(e.get('operation')) or markers(e)[0]==markers(obs)[0]
        newer=[x for x in events if clears(x)]
        if any(x[2]>t for x in newer):
            ref=max(newer,key=lambda x:x[2])[3]
            hyp('Failure still active','refuted','A later successful observation covers the same check or execution scope.',[r,ref])
        elif newer:
            ties.extend([r,newer[0][3]])
            missing.append('Obtain the attempt sequence. Conflicting terminal events share a timestamp.')
        else: kept.append(row)
    return kept,ties,successful

def render_graph(paths,graph,target,focus,refs,roots,events,names,alert,routes,steps,correlated):
    by_node=defaultdict(list)
    for n,k,t,r,e in events: by_node[n].append(r)
    by_node[target].append(alert)
    candidates={x['node'] for x in roots}
    # Directly witnessed hops only. A shortcut across multiple components
    # identifies an ancestor but cannot uniquely designate intermediate edges.
    edge_path=set(correlated)
    unique=lambda v:list(dict.fromkeys(v))
    nodes=[]
    for n in paths:
        role='target' if n==target else 'origin' if n==focus else 'candidate' if n in candidates else 'upstream'
        nodes.append(dict(id=names[n],role=role,refs=unique(by_node[n]+(refs if n==focus else [])+[routes])))
    edges=[]
    for x,y in dict.fromkeys((e['from'],e['to']) for e in graph if e['to'] in paths):
        active=(x,y) in edge_path
        edges.append({'from':names[x],'to':names[y],'kind':'correlated' if active else 'dependency',
                      'refs':unique([routes]+(refs if active else by_node[x][:2]))})
    return dict(nodes=nodes,edges=edges,queries=[x for x in steps if x['action'] in
        ('Read blocking operation','Test causal link','Withhold attribution','Interpret failed operation',
         'Test competing causes','Locate the first key divergence','Check outcome scope','Request further evidence')])
