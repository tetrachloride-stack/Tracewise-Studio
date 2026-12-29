"""Group distinct operational observations into independently supported hypotheses."""
import re

from . import agent13, semantics15 as sem
from .data import instant
from .review16 import safe_fragment
from .playbooks import typed_family

# Prefer statements about the failed operation over generic service names, status
# codes, affected resources or deployments. These are general mechanism patterns.
MECHANISMS = {
    'schema': r'(?:extra|added|differing|dropped|renamed|removed|unknown|unexpected|undefined) (?:an? |the )?(?:columns?|fields?|indexes|indices|index|attributes?)|(?:column|field|index|schema|structure|layout|format|protocol|contract|type).{0,45}(?:does not exist|doesn.t match|not present|not found|mismat|incompatib|different|unsupported)|(?:migration|replication).{0,55}(?:different tables|different layouts|incompatib)',
    'sql': r'lock wait|row locks?|blocked transactions?|slow query|query plan regression|deadlock|(?:queries|query|sql statement|transaction).{0,45}(?:syntax|locking|lock contention|full scan|deadlock|parse error|saturation|blocks (?:a |the )?table)|(?:export|backup|reporting) (?:query|queries|transaction).{0,55}(?:contention|lock|replica lag)',
    'access': r'(?:credential|secret|certificate|token|access key|password).{0,45}(?:expir|revok|denied|invalid|not accepted|removed|rotated incorrectly)|(?:permission|authentication|authorization) (?:is |was )?(?:denied|failed|failure|rejected)|permission denied|certificate verify failed|network partition|(?:bgp|route|route advertisement).{0,40}(?:withdraw|filter|leak|incorrect|dropped)|\b(?:401|403|NXDOMAIN)\b',
    'config': r'misconfig\w*|out of memory|no space left|oomkill|(?:limit|setting|configuration|flag|environment|pool|quota|disk|memory).{0,45}(?:mismatch|exhaust|too (?:low|small|high)|set incorrectly|at capacity|invalid|incorrect|override)|(?:incompatible|incorrect|invalid|wrong|unsupported) (?:runtime|dependency version|version|config\w*|settings?|environment variables?|kernel defaults?)|(?:missing|cannot find) (?:a |the )?(?:configured dependency|system package|installed dependency|dependency)',
    'pipeline': r'(?:scheduler|schedule|cron|trigger|queue|dispatcher|orchestrat\w*|heartbeat|checkpoint).{0,55}(?:lost|skipped|did not|stopped|stalled|deadlock|ceased|not processed|stuck|unconfirmed)|(?:missed|duplicated|stuck) (?:job dispatch|scheduled run|cron|trigger|checkpoint)|(?:jobs?|tasks?|events?) (?:kept |were )?(?:requeued|rescheduled)|(?:redelivery|retry) loop',
    'api': r'\b429\b|retry.after|rate.limit|circuit breaker|(?:remote|external|partner|vendor|endpoint|rpc|upstream api).{0,60}(?:refus|throttl|retired|returned (?:invalid|unexpected|an unexpected)|reject\w*|rate limit|invalid response)|(?:returned|received) (?:a |an )?(?:malformed|invalid) (?:response|reply)',
    'quality': r'(?:duplicate|corrupt\w*|malformed|unexpected|missing|invalid|truncated|incomplete|stale) (?:source |input )?(?:records?|rows?|data|records? keys?|values?|payload|aggregation results?)|checksum mismatch|duplicate primary key|missing partition data|count mismatch|(?:data|events?|rows?|values?) (?:were |are )?(?:double.counted|dropped during|missing from|out of range)',
    'code': r'(?:assertion|unit test|integration test|spec|test suite).{0,35}(?:failed|did not|expected|mismatch)|(?:AssertionError|Segmentation fault|NullPointerException|TypeError|NameError|SyntaxError|NoSuchMethodError|ClassCastException|LinkageError|undefined reference|undefined symbol|data race|race condition|infinite loop|segfault|stack overflow|index out of bounds|null (?:pointer|dereference)|(?:compilation|compiler) error)|(?:exception|panic|crash).{0,52}(?:caused by|during|when it|while parsing)|\berror(?:\[\w+\])?:.{0,70}(?:expected|invalid syntax|undeclared|no matching|unresolved symbol)',
    'cloud': r'(?:provider|platform|cloud|availability zone|data ?cent\w+|regional.{0,11}infrastructure).{0,60}(?:power loss|lost power|hardware failure|router failure|network isolation|isolated|backbone congestion|routing loss|fiber cut)|(?:power loss|fiber cut|switch failure|provider fault).{0,55}(?:region|zone|facility|data ?cent\w+)',
}
MECHANISMS = {family: re.compile(pattern, re.I) for family, pattern in MECHANISMS.items()}
CONTROLS = sem.rx(r'\b(?:unaffected|remained (?:healthy|available|operational)|continued to work|operated normally|scope limited|excluded|elsewhere (?:normal|unaffected))\b')
CHANGE = sem.rx(r'(?:rollout|deploy\w*|configuration change|settings? change|new image|migration|rotat\w*|maintenance|upgrade|failover)')
CHANGED_SETTING = sem.rx(r'(?:configuration|settings?|parameters?|flag|rollout|new image|base image|resource limit|package version)')
DENIAL = sem.rx(r'\b(?:ruled out|hypothetical|simulated|runbook|not due to|not the cause|no evidence|no sign|no known)\b')
BOOT = sem.rx(r'\b(?:build exited|exit code|exited with|failed due to previous errors|tests? failed\s*$)')

def observations(events, current, latest, paths, stale, active, cutoff):
    found = {}
    for key, event in events.items():
        component = event['component']
        if component not in paths or key in stale:
            continue
        if current and not any(agent13.compatible(event, events[ref]) for ref in current):
            continue
        at = instant(event['at'])
        onset = instant(event['onset_at']) if event.get('onset_at') else None
        parts = [
            safe_fragment(event[field])
            for field in ('message', 'detail', 'reason', 'exception_type', 'error_code')
            if isinstance(event.get(field), str)
        ]
        text = '. '.join(dict.fromkeys(item for item in parts if item))[:170]
        if not text or DENIAL.search(text) or re.search(r'\b(?:retry policy for|reviewed yesterday|hypothet\w*|example of)\b',text,re.I):
            continue
        strong = {family for family, pattern in MECHANISMS.items() if pattern.search(text)}
        features = sem.extract(event, key in active, at < cutoff)
        cues = set(features['tags']) if features else set()
        if BOOT.search(text) and not strong:
            cues.clear()
        kind = event.get('kind', 'info')
        found[key] = dict(
            ref=key, event=event, component=component, at=at, onset=onset,
            message=text, strong=strong, cues=cues,
            typed=typed_family(event) if key in active else None,
            symptom=bool(sem.IMPAIR.search(text) or key in active),
            control=bool(CONTROLS.search(text) or kind == 'success'),
            regional=bool(sem.REGION.search(text)),
            provider=bool(sem.PLATFORM.search(text)),
            wide=bool(sem.SCOPE.search(text)),
            changed=bool(kind == 'deploy' or CHANGE.search(text)),
            prior=at < cutoff,
            after=bool(latest and (onset or at) > latest),
            unaligned=bool(latest and not onset and at > latest),
        )
    return found

def packet(facts, target, cutoff):
    """Select a bounded timeline while retaining changes and unaffected controls."""
    aliases = {key: f'S{i + 1}' for i, key in enumerate(
        [target] + sorted({r['component'] for r in facts.values()} - {target})
    )}
    ordered = sorted(
        facts.values(),
        key=lambda r: (
            -int(bool(r['strong'])), -int(r['changed'] or r['control']),
            -int(r['symptom']), r['at'], r['ref']
        )
    )
    used = []
    text_seen = set()
    for row in ordered:
        signature = row['component'], row['message']
        if signature not in text_seen:
            used.append(row)
            text_seen.add(signature)
        if len(used) == 12:
            break
    used.sort(key=lambda r: (r['at'], r['ref']))
    refs, lines = [], []
    for row in used:
        ago = round((cutoff - row['at']).total_seconds() / 60)
        onset = (f" began {round((cutoff - row['onset']).total_seconds()/60)}m ago"
                 if row['onset'] is not None else '')
        alias = aliases[row['component']]
        relation = 'affected service' if row['component'] == target else 'upstream dependency'
        kind = 'change' if row['changed'] else 'control' if row['control'] else 'observation'
        refs.append(row['ref'])
        lines.append(f'{alias} {relation} {kind} seen {ago}m ago{onset}. ' + row['message'][:120])
    return refs, lines

def common_scope(item, other, paths):
    same = item['component'] == other['component']
    ancestor = (item['component'] in paths[other['component']] or
                other['component'] in paths[item['component']])
    if not (same or ancestor) or item['message'] == other['message']:
        return False
    return agent13.compatible(item['event'], other['event'])

def signals(facts, ancestors):
    """Yield evidence-led hypotheses and their strongest observation groups."""
    paths = {unit: set(path) | {unit} for unit, path in ancestors.items()}
    for ref, row in facts.items():
        if row['prior'] or row['control'] or (row['after'] and not row['unaligned']):
            continue
        others = [v for v in facts.values() if not v['prior'] and common_scope(row, v, paths)]
        others.sort(key=lambda v: (v['at'], v['ref']))
        for fam in sorted(row['strong']):
            related = [
                v for v in others
                if fam in (v['strong'] | v['cues']) or
                (v['symptom'] and v['component'] != row['component'])
            ]
            if row['unaligned'] and not related:
                continue
            refs = [ref] + [v['ref'] for v in related[:3]]
            score = 3.02 + min(.42, len(related)*.23) - .32*row['unaligned']
            yield fam, row['component'], refs, score, 'Mechanism detail'
        # A change must precede impact and be associated with a matching
        # failure on the same unit. Keep change records as context otherwise.
        if row['changed'] and not row['after'] and CHANGED_SETTING.search(row['message']):
            consequence = [v for v in others if v['symptom'] and not v['control'] and
                           v['at'] >= row['at'] and v['component'] == row['component']]
            corroborators = [v for v in others if v['control'] or 'config' in v['strong']]
            if consequence and corroborators:
                yield 'config', row['component'], [ref, consequence[0]['ref'], corroborators[0]['ref']], 3.04, 'Change and matched outcome'
        if row['provider'] and row['regional'] and row['symptom'] and not row['changed']:
            contrast = [v for v in others if ((v['control'] and v['regional']) or
                        (v['provider'] and v['wide'] and v['symptom']))]
            scope = [v for v in others if v['provider'] and (v['regional'] or v['wide'])]
            if contrast and scope:
                # Shared regional symptoms justify a hypothesis; cause remains likely.
                refs = list(dict.fromkeys((ref, contrast[0]['ref'], scope[0]['ref'])))
                yield 'cloud', row['component'], refs, 2.97 - .16*row['unaligned'], 'Provider scope and contrast'
