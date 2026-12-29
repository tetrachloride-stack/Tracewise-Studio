"""Admission and ranking of hypotheses against scoped operating observations.

The rules use mechanisms and evidence roles. A plausible model label can
support an admitted hypothesis, but model output cannot supply evidence.
"""
import re

from . import agent13, evidence16
from .data import clean
from .inquiry import UNSAFE
from .qwen14 import PRIVATE, fragment

# A local predicate must establish which operation or resource broke. Avoid
# alert vocabulary such as "degraded", "timeout" or "failed" as sole evidence.
MECHANISMS = {
    'access': (
        r'\b(?:expired|revoked|invalid) (?:\w+ )?(?:credential|secret|certificate|token|key)s?\b',
        r'\b(?:credential|secret|certificate|token|key)s?\b.{0,34}\b(?:expir\w*|revok\w*|invalid|rejected)\b',
        r'\b(?:authentication|authorization|permission|access) (?:was |is |were )?(?:denied|rejected|revoked)\b',
        r'\b(?:permission denied|access denied|certificate verify failed|tls handshake failed|'
        r'connection refused|nxdomain|network partition|no route to host|invalid signature)\b',
        r'\b(?:dns |route |routing |bgp )?(?:propagation|announcement|advertisement)s?\b.{0,32}\b(?:incorrect|withdrawn|dropped|leaked)\b',
    ),
    'api': (
        r'\b(?:retry.after|too many requests|rate limit (?:exceeded|reached)|rate limited|quota exceeded by vendor)\b',
        r'\b(?:external|vendor|partner|remote|upstream) (?:\w+ ){0,3}(?:api|endpoint|provider|service)\b.{0,48}'
        r'\b(?:throttl\w*|rate limit\w*|revoked endpoint|rejected requests|malformed responses|unexpected payload)\b',
        r'\b(?:api|endpoint|upstream|rpc)\b.{0,35}\b(?:returned|sent) (?:an? )?(?:invalid|malformed|unexpected|empty) (?:payload|reply|response)\b',
        r'\b(?:responded|returned|status|http)\b.{0,12}\b429\b',
    ),
    'cloud': (
        r'\b(?:datacent\w+|data cent\w+|provider|cloud|managed platform|availability zone|regional infrastructure)\b'
        r'.{0,70}\b(?:power loss|lost power|router failure|hardware fault|switch failure|backbone congestion|'
        r'fiber cut|link cut|network isolation|physical interruption|cooling failure|control plane unavailable)\b',
        r'\b(?:power loss|fiber cut|link cut|power failure|hardware failure|failed hardware|cooling failure|'
        r'router failure|switch failure|network isolation|backbone congestion)\b.{0,70}'
        r'\b(?:provider|cloud|availability zone|datacent\w+|data cent\w+|facility|region)\b',
    ),
    'code': (
        r'\b(?:AssertionError|NullPointerException|TypeError|NameError|SyntaxError|NoSuchMethodError|'
        r'ClassCastException|LinkageError|IndexError|DataRace|segfault|segmentation fault|'
        r'undefined symbol|undefined reference|data race|race condition|infinite loop|'
        r'stack overflow|deadlocked threads?|index out of bounds|null (?:pointer|dereference))\b',
        r'\b(?:implementation|algorithm|logic|internal code|application code|library|parser|routine)\b'
        r'.{0,55}\b(?:defect|bug|entered an? infinite|miscalculat\w*|dereferenc\w*|'
        r'reprocessed the same|invalid memory|exhausted the stack)\b',
        r'\b(?:compiler error|compilation error|panic while|crash while|uncaught exception)\b',
        r'\b(?:failed assertion|assertion failed)\b',
    ),
    'config': (
        r'\b(?:misconfigured|misconfiguration|out of memory|oomkill\w*|no space left|out of disk space)\b',
        r'\b(?:runtime|memory|disk|inode|storage|file descriptor|heap|connection|thread|process|ephemeral port|socket|resource) (?:limit|capacity|pool|table)s?\b'
        r'.{0,38}\b(?:exhaust\w*|saturat\w*|too low|insufficient|reached|full|set incorrectly)\b',
        r'\b(?:ephemeral ports?|socket descriptors?|file descriptors?|memory|disk space|thread pool)\b.{0,34}'
        r'\b(?:exhaust\w*|deplet\w*|saturat\w*|unavailable because the limit)\b',
        r'\b(?:ran out of|exhausted) (?:available )?(?:ephemeral ports?|file descriptors?|memory|disk space|process slots)\b',
        r'\b(?:wrong|invalid|incompatible|incorrect|mis-set|missing) (?:\w+ ){0,2}'
        r'(?:setting|config\w*|parameter|environment variable|feature flag|runtime version|package version)s?\b',
        r'\b(?:flag|setting|configuration|parameter|limit)\b.{0,42}\b(?:mismatch|wrong value|set to the wrong|incorrect|invalid|missing|unintended)\b',
    ),
    'pipeline': (
        r'\b(?:scheduler|dispatcher|runner|orchestrator)\b.{0,38}\b(?:stopped (?:starting|dispatching)|'
        r'failed to (?:start|dispatch|enqueue)|missed|never triggered|stuck|misfir\w*|lost (?:the )?lease)\b',
        r'\b(?:dispatch|orchestration|scheduling|cron)\b.{0,32}\b(?:stopped|failed|blocked|paused|misfir\w*|skipped)\b',
        r'\b(?:expired lease|missed (?:scheduled run|cron run|job trigger)|broken dependency cycle|'
        r'cyclic dependency|checkpoint stalled|checkpoint stopped advancing|job misfire)\b',
        r'\b(?:jobs|messages|tasks|events|workers|dispatchers)\b.{0,23}\b(?:continually|repeatedly|kept)\b.{0,21}\b(?:requeued|redelivered|rescheduled)\b',
    ),
    'quality': (
        r'\b(?:duplicate|truncated|corrupt\w*|invalid|missing|malformed|obsolete|stale) '
        r'(?:(?:input|source|partition|batch|output) )?(?:data|records?|rows?|values?|keys?|event payloads?)\b',
        r'\b(?:data|rows|records|values|keys|updates)\b.{0,44}\b(?:duplicated|lost during|disappeared from|were never written|mismatched checksums|'
        r'out of range|outside the valid range|truncated|corrupt\w*|missing|double.counted)\b',
        r'\b(?:checksum mismatch|inconsistent checksum|row count mismatch|duplicate key|'
        r'invalid timestamp|invalid date|unexpected null values|not-null violation)\b',
    ),
    'schema': (
        r'\b(?:schema|deserialization|contract|structural|field|column|layout|wire format|'
        r'protobuf|avro|data type|type)\b.{0,54}\b(?:mismatch|incompatible|unsupported|'
        r'does not exist|was not found|was missing|not recognized|not expected|not supported)\b',
        r'\b(?:incompatible|unknown|undeclared|unexpected|missing) (?:\w+ ){0,2}'
        r'(?:column|field|attribute|schema|record type|wire format)s?\b',
        r'\b(?:schema|contract|column|field|datatype|data type|nullable|layout)\b.{0,35}'
        r'\b(?:cannot deserialize|deserialization failed|required field|could not decode|no longer present)\b',
        r'\b(?:schema|contract|table metadata|record layout|data type) (?:drift|inconsistency|difference|conflict)\b',
        r'\b(?:inconsistent|conflicting|differing) (?:table metadata|column definitions|record layouts|schema versions|type definitions)\b',
    ),
    'sql': (
        r'\b(?:transaction deadlock|lock wait|locking contention|contended locks?|row locks?|table locks?|'
        r'query plan regress\w*|query execution plan changed|ambiguous column reference|'
        r'invalid sql syntax|sql parse error|sql syntax error)\b',
        r'\b(?:slow|blocked|blocking|invalid|expensive|malformed) (?:sql|transactions?|queries|query)\b',
        r'\b(?:query|queries|transaction|transactions|sql|statement)\b'
        r'.{0,48}\b(?:deadlock|wait(?:ed|ing) on (?:a |the )?locks?|full table scan|lock contention|'
        r'parse error|query planner|rolled back because of|blocked by a lock)\b',
    ),
}
PATTERNS = {k: tuple(re.compile(p, re.I) for p in patterns) for k, patterns in MECHANISMS.items()}
CONTROL = re.compile(
    r'\b(?:unaffected|remained (?:healthy|available|operational|unchanged)|continued to (?:work|succeed|run)|'
    r'operated normally|no (?:impact|errors?|interruption)|working normally|did not (?:fail|experience))\b', re.I
)
DIRECTIONAL = re.compile(r'\b(?:waiting (?:for|on)|depends on|blocked by|rejected by|propagated|upstream failure)\b', re.I)
NEGATED = re.compile(
    r'\b(?:ruled out|not (?:the |a )?cause|not due to|not experiencing|no (?:evidence|indication|report|sign)|'
    r'could have|possibly|maybe|simulated|hypothetical|historical example|example of|runbook)\b', re.I
)
NEUTRAL_CHANGE = re.compile(
    r'\b(?:rollout|rolled out|released|release|deployed|deployment|activated|enabled|updated|changed|migration|upgrade)\b',
    re.I
)
MATCHED_CHANGE = re.compile(
    r'\b(?:only (?:the |new |affected )?(?:hosts?|nodes?|instances?|cohort|fleet|workers?|versions?|configuration)|'
    r'(?:old|unchanged|prior|previous|control) (?:\w+ ){0,2}(?:version|configuration|cohort|nodes?|instances?)|'
    r'(?:rollout|new version|new configuration) (?:group|cohort))\b', re.I
)
SCOPE_WIDE = re.compile(
    r'\b(?:multiple|several|independent|unrelated|across|different|cross[ -]region|all)\b.{0,40}'
    r'\b(?:service|zone|region|tenant|account|project|customer|workload)s?\b', re.I
)
SHARED_LAYER = re.compile(
    r'\b(?:regional|provider|cloud|platform|availability zone|datacent\w*|data cent\w*|'
    r'control plane|shared storage|network backbone|point of presence)\b', re.I
)
SAME_SCOPE_WORDS = re.compile(
    r'\b(?:zone|regional|region|location|cohort|version|unchanged|scope|replica|partition|node)\w*\b', re.I
)
WRAPPER_STATUS = {'408', '500', '502', '503', '504'}
GENERIC_KIND = {'timeout', 'unavailable', 'failed', 'critical', 'error'}


# Credential-bearing fields remain private. Emit only a fixed fact when the
# credential state is explicitly described, never the original text or value.
AUTH_STATE = re.compile(
    r'\b(?:expir(?:ed|y)|revok(?:ed|ation)|invalid) (?:[a-z]+ )?'
    r'(?:credential|secret|token|certificate|password)s?\b|'
    r'\b(?:credential|secret|token|certificate|password)s? (?:was |were |are |is |had )?'
    r'(?:expired|revoked|invalid|rejected)\b|'
    r'\b(?:authorization|authentication|permission|access) (?:was |is )?(?:denied|rejected)\b',
    re.I,
)


def collect(events, current, latest, paths, stale, active, cutoff):
    """Retain an access mechanism when source text must be withheld from Qwen."""
    projected = {}
    for ref, row in events.items():
        body = clean(' '.join(str(row.get(key, ''))[:350] for key in
                              ('message', 'detail', 'reason')), 800)
        state = AUTH_STATE.search(body)
        if (body and PRIVATE.search(body) and '[masked]' not in body and
                not UNSAFE.search(body) and not NEGATED.search(body) and state and
                _positive(body, state)):
            statement = state.group().lower()
            if 'expir' in statement:
                message = 'The source reported an expired credential.'
            elif 'revok' in statement:
                message = 'The source reported a revoked credential.'
            elif 'invalid' in statement:
                message = 'The source reported an invalid credential.'
            elif re.search(r'\b(?:credential|secret|token|certificate|password)s?\b', statement):
                message = 'The source reported that a credential was rejected.'
            else:
                # Use a role-equivalent phrase that the model redactor permits.
                message = 'The source reported access was denied.'
            projected[ref] = dict(
                row, message=message,
                detail='', reason='', exception_type='', error_code=row.get('error_code',''),
            )
        elif body and PRIVATE.search(body) and '[masked]' not in body and not UNSAFE.search(body):
            # Keep unrelated safe clauses when a benign noun in another
            # clause triggered the model redactor. Drop the suspect clause.
            retained = [fragment(clause) for clause in _clauses(body)]
            retained = '. '.join(item for item in retained if item)
            projected[ref] = dict(row, message=retained, detail='', reason='') if retained else row
        else:
            projected[ref] = row
    return evidence16.observations(projected, current, latest, paths, stale, active, cutoff)

def _clauses(message):
    return [
        clause.strip()
        for clause in re.split(r'(?<=[.!?;])\s+|\b(?:but|whereas|however)\b', message)
        if clause.strip() and not NEGATED.search(clause)
    ]


def _positive(clause, match):
    before = clause[max(0, match.start() - 40):match.start()].lower()
    if re.search(r'\b(?:no|without|not|never)\b(?:\s+[a-z]+){0,3}\s*$', before):
        return False
    after = clause[match.end():match.end() + 48].lower()
    if re.match(r'\s*(?:was|were|is|are)?\s*(?:not observed|ruled out|unconfirmed|was not seen)', after):
        return False
    return True


def _signature(message):
    return ' '.join(re.findall(r'[a-z]+', message.lower()))


def _distinct(left, right):
    a, b = _signature(left['message']), _signature(right['message'])
    return bool(a and b and a != b and
                (min(len(a), len(b)) < 20 or not (a in b or b in a)))


def _arrival(row):
    return row['onset'] or row['at']


def _compatible(left, right, paths):
    u, v = left['component'], right['component']
    return (
        _distinct(left, right)
        and (u == v or u in paths.get(v, ()) or v in paths.get(u, ()))
        and agent13.compatible(left['event'], right['event'])
    )


def _mechanisms(row):
    explicit = set()
    for sentence in _clauses(row['message']):
        if CONTROL.search(sentence):
            continue
        for family, patterns in PATTERNS.items():
            if any(_positive(sentence, match) for pattern in patterns for match in pattern.finditer(sentence)):
                explicit.add(family)
    tight = row.get('typed')
    event = row['event']
    if tight in ('api', 'cloud') and (
        str(event.get('status')) in WRAPPER_STATUS or
        (str(event.get('kind')).lower() in GENERIC_KIND and not any(
            event.get(k) for k in ('error_code', 'exception_type', 'sqlstate', 'grpc_status')
        ))
    ):
        tight = None
    if tight:
        explicit.add(tight)
    return explicit, tight


def _scope(lead, related, target, *, family=None):
    """Identify an observed impact that can be scoped to this component."""
    if lead['component'] == target:
        return True
    for row in related:
        if row['component'] != target or not row['symptom'] or row['control']:
            continue
        if (agent13.linked(lead['event'], row['event']) or DIRECTIONAL.search(row['message'])
                or (family == 'cloud' and SHARED_LAYER.search(lead['message']))):
            return True
        if not lead['after'] and _arrival(lead) <= row['at']:
            return True
    return False


TOPIC = {
    'access': r'\b(?:credential|authenticat\w*|permissions?|sign.in|certificate|tls|dns|routing|translation ports?|connectivity|connection reset|network path)\b',
    'api': r'\b(?:remote|upstream|vendor|endpoint|rpc|interface|dependency|integration|api)\b',
    'cloud': r'\b(?:facility|colocation|availability zone|control plane|provider|regional|cloud|backbone|shared infrastructure|storage capacity|power)\b',
    'code': r'\b(?:process|proxy|binary|filter|thread|service|frontend|parser|implementation|client|function)s?\b',
    'config': r'\b(?:memory|cpu|ports?|resources?|allocations?|capacity|pool|configuration|settings?|feature flag|environment|replicas?)\b',
    'pipeline': r'\b(?:scheduler|scheduled run|build|rebuild|checkpoint|worker|dispatcher|task|queue)\w*\b',
    'quality': r'\b(?:records?|rows?|values?|fields?|data|changes|events?)\b',
    'schema': r'\b(?:schema|columns?|fields?|indexes|tables?|index|contract|layout|nullable|data type)\b',
    'sql': r'\b(?:queries|query|transactions?|database locks?|sql|statement|write.ahead log)\b',
}
STATE = {
    'access': r'denied|refused|partition|unreachable|lost connections?|losing connections?|reset|expired|exhaust|no route|fail\w* to connect',
    'api': r'reject|return\w* (?:more errors|errors?|invalid|malformed)|error responses?|throttl|latency|taking longer',
    'cloud': r'power (?:problem|loss|failure)|offline|isolation|unreachab|constraints?|unavailab|hardware|exhaust',
    'code': r'crash|deadlock|stuck|not respond to (?:timeout|cancel)|panic|blocked threads?|infinite|leak',
    'config': r'throttl|exhaust|saturat|constraints?|pressure|at (?:the )?limit|overload|no available|too (?:low|high|small)|settings? change',
    'pipeline': r'canceled|cancelled|failed|no completed|no successful|never started|missed|stale|not run|stopped advancing',
    'quality': r'absent|(?:not|never) restored|missing|incomplete|double.counted|lost|duplicated|stale|no data|from a copy taken',
    'schema': r'dropped|removed|unequal|incompatible|unexpected|differing|unknown|changed (?:the )?order|inconsisten|different layouts?',
    'sql': r'long.running|slow|expensive|lock|blocked|contention|accumulat|not progressing|query load',
}
TOPIC = {family:re.compile(pattern,re.I) for family,pattern in TOPIC.items()}
STATE = {family:re.compile(pattern,re.I) for family,pattern in STATE.items()}

def _theme(row, family):
    if row['control'] or row['prior'] or (row['after'] and row['onset'] is not None):
        return False
    return any(TOPIC[family].search(s) and STATE[family].search(s) for s in _clauses(row['message']))

def structural(facts, paths, *, target, family, model_refs):
    """Corroborate a proposed general mechanism with cited stage evidence and outcome.

    A stage-specific observation and a distinct downstream effect or control can
    support a qualitative hypothesis. Scope and timing establish association
    only. A model cannot supply the stage, effect, scope, or timing predicate.
    """
    if family not in TOPIC:
        return None
    cited = [facts[ref] for ref in dict.fromkeys(model_refs) if ref in facts]
    if not cited:
        return None
    chosen = []
    for anchor in cited:
        if not _theme(anchor, family):
            continue
        unit = anchor['component']
        effects = [r for r in facts.values() if r['ref'] != anchor['ref'] and not r['prior']
                   and r['symptom'] and not r['control'] and _compatible(anchor, r, paths)
                   and (r['component'] in paths.get(unit, ()) or unit == r['component'])]
        effects.sort(key=lambda r:(r['component'] != target, r['ref'] not in model_refs, r['at'],r['ref']))
        scoped_controls = [r for r in facts.values() if r['control'] and not r['prior']
                           and _compatible(anchor,r,paths) and SAME_SCOPE_WORDS.search(r['message'])]
        linked = any(agent13.linked(anchor['event'], effect['event']) for effect in effects)
        if not effects or (unit != target and not any(r['component']==target for r in effects)):
            continue
        if family == 'api' and unit == target and not any(TOPIC['api'].search(r['message']) for r in effects):
            continue
        if family == 'cloud' and not (anchor['provider'] or SHARED_LAYER.search(anchor['message']) or
                                     re.search(r'facility|colocation|backbone',anchor['message'],re.I)):
            continue
        if family in {'code','schema'} and anchor['changed'] and not any(
            _theme(other,family) or (family=='code' and STATE[family].search(other['message'])) for other in effects
        ):
            continue
        earlier = not anchor['after'] and any(_arrival(anchor)<=r['at'] for r in effects)
        if not (earlier or linked or scoped_controls or
                (anchor['unaligned'] and (unit != target or anchor['symptom']))):
            continue
        # Use the corroborating observation rather than an unrelated calendar
        # change or another wrapper on an unaffected service.
        score = 2.98 + .14*linked + .10*bool(scoped_controls) + .06*earlier
        chosen.append(_row(anchor,family,score,True,
            'Scoped stage observation and separate affected operation',
            mechanism=[anchor],scope=effects[:1],controls=scoped_controls[:1],linked=linked))
    return max(chosen,key=lambda row:row['score'],default=None)


def _bundled(lead, match, effect, control, change):
    refs = [lead['ref']]
    groups = {'mechanism_refs':[], 'scope_refs':[], 'control_refs':[], 'change_refs':[]}
    roles = [(match, 'mechanism_refs'), (effect, 'scope_refs'),
             (control, 'control_refs'), (change, 'change_refs')]
    for source, key in roles:
        for row in source:
            ref = row['ref']
            if ref in refs or len(refs) < 4:
                if ref not in groups[key]:
                    groups[key].append(ref)
                if ref not in refs:
                    refs.append(ref)
    return refs, groups


def _row(lead, family, score, qualified, basis, *, mechanism=(), scope=(),
         controls=(), changes=(), linked=False, historical=False, typed=False):
    refs, groups = _bundled(lead, mechanism, scope, controls, changes)
    return dict(
        family=family, component=lead['component'], score=round(score, 5),
        refs=refs, qualified=bool(qualified), basis=basis, specific=bool(mechanism),
        independent=len(refs) > 1, active=bool(lead['symptom']), linked=linked,
        history_only=historical, typed_witness=typed, **groups,
    )


def evaluate(facts, paths, *, target):
    """Return one strongest supported group or unresolved lead per mechanism and unit.

    Facts use the structure from :func:`evidence16.observations`. Observation
    time and a confirmed onset remain separate. Distinct evidence from the
    same run or dependency can establish scope, while a control cannot
    establish the mechanism alone.
    """
    lookup = {ref: _mechanisms(row) for ref, row in facts.items()}
    pairs = {}

    def record(candidate):
        key = candidate['component'], candidate['family']
        priority = candidate['qualified'], candidate['score']
        old = pairs.get(key)
        if old is None or priority > (old['qualified'], old['score']):
            pairs[key] = candidate

    for ref, lead in facts.items():
        if lead['prior'] or (lead['after'] and lead['onset'] is not None):
            continue
        explicit, tight = lookup[ref]
        if lead['control'] and not explicit:
            continue
        compatible = [
            other for key, other in facts.items() if key != ref and
            not other['prior'] and _compatible(lead, other, paths)
        ]
        compatible.sort(key=lambda other: (other['at'], other['ref']))
        impacts = [o for o in compatible if o['symptom'] and not o['control'] and
                   (o['at'] >= _arrival(lead) or lead['after'])]
        controls = [o for o in compatible if o['control'] and CONTROL.search(o['message'])]
        changes = [o for o in compatible if o['changed'] and not o['control'] and
                   _arrival(o) <= _arrival(lead)]
        # The archived projection may carry older evidence from the same run.
        # Supply those entries as context without using them as onset proof.
        changes.extend(
            other for key, other in facts.items() if key != ref and other['prior'] and
            other['changed'] and other['event'].get('history17') and
            other['component'] == lead['component'] and _compatible(lead, other, paths) and
            _arrival(other) <= _arrival(lead)
        )
        for family in sorted(explicit):
            if family == 'cloud' and agent13.LOCAL.search(lead['message']):
                continue
            peers = [
                o for o in compatible
                if family in lookup[o['ref']][0] and not o['control']
                and not (o['after'] and o['onset'] is not None)
            ]
            has_scope = _scope(lead, impacts + peers, target, family=family)
            linked = any(agent13.linked(lead['event'], o['event']) for o in impacts + peers)
            local_impact = any(o['component'] == lead['component'] for o in impacts + peers)
            scoped = has_scope and (
                family == tight
                or lead['symptom']
                or bool(local_impact or linked or peers)
            )
            if lead['after'] and lead['onset'] is None:
                # Allow a direct observation discovered after impact if the
                # same failing service or a linked request supplies support.
                scoped = scoped and bool(local_impact or linked)
            score = 4.42 if family == tight else 3.41
            score += .24 * bool(peers) + .16 * linked + .09 * bool(local_impact)
            if lead['after'] and lead['onset'] is None:
                score -= .16
            if not scoped:
                score = min(score, 2.20)
            record(_row(
                lead, family, score, scoped,
                'Machine-reported failure mechanism' if family == tight else 'Explicit operational mechanism',
                mechanism=[lead] + peers[:1], scope=impacts[:1], changes=changes[:1], linked=linked, typed=family == tight,
            ))

        # A shared failure without direct hardware text needs breadth or a
        # healthy counterpart and an observed provider-layer failure.
        if (lead['symptom'] and not lead['changed'] and not agent13.LOCAL.search(lead['message']) and
                SHARED_LAYER.search(lead['message'])):
            broad = bool(SCOPE_WIDE.search(lead['message']))
            region_controls = [o for o in controls if SAME_SCOPE_WORDS.search(o['message'])]
            provider_peers = [
                o for o in compatible if o['symptom'] and not o['control'] and
                SHARED_LAYER.search(o['message']) and SCOPE_WIDE.search(o['message']) and
                not agent13.LOCAL.search(o['message'])
            ]
            if (broad and region_controls) or (provider_peers and (region_controls or broad)):
                scoped = _scope(lead, provider_peers + impacts, target, family='cloud')
                record(_row(
                    lead, 'cloud', 3.12 if scoped else 2.16, scoped,
                    'Shared-layer failure with independent breadth or a healthy scope control',
                    mechanism=[lead] + provider_peers[:1], scope=impacts[:1], controls=region_controls[:1],
                    linked=any(agent13.linked(lead['event'], o['event']) for o in provider_peers + impacts)
                ))

        # Chronology alone is a lead. A matched cohort or explicit faulty
        # setting must be present to qualify a change-driven diagnosis.
        if lead['changed'] and not lead['after'] and not lead['control'] and NEUTRAL_CHANGE.search(lead['message']):
            outcome = [o for o in impacts if o['component'] == lead['component']]
            comparison = [o for o in controls if MATCHED_CHANGE.search(o['message'])]
            observed = [o for o in outcome if 'config' in lookup[o['ref']][0]]
            if outcome:
                qualified = _scope(lead, impacts, target) and bool(comparison or observed)
                record(_row(
                    lead, 'config', 3.18 if qualified else 2.00, qualified,
                    'Change and scoped control' if comparison else 'Change with a reported setting problem' if observed
                    else 'Change preceded impact; matched control still required',
                    mechanism=observed[:1], scope=outcome[:1], controls=comparison[:1], changes=[lead]
                ))
    return sorted(pairs.values(), key=lambda row: (-row['score'], row['component'], row['family']))


def model_support(group, model_refs):
    """Require independent group support and at least one substantive cited overlap."""
    refs = set(group['refs'])
    cited = set(model_refs)
    explanatory = set(group['mechanism_refs']) | set(group['change_refs']) | set(group['control_refs'])
    return (
        group['qualified'] and len(refs) >= 2 and bool(refs & cited & explanatory)
    )
