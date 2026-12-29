"""Rank competing interpretations of validated observations."""
from dataclasses import dataclass
from pathlib import Path
import re
from subprocess import SubprocessError

from .data import clean, iso
from .qwen14 import PRIVATE
from .inquiry import UNSAFE
from .retrieval19 import _display_id, _safe
from .ci20 import _witness
from . import pipeline20 as pipeline


@dataclass(frozen=True)
class Reading:
    text: str
    path: dict
    priority: int


@dataclass(frozen=True)
class Meaning:
    family: str
    name: str
    description: str
    subject: tuple
    predicate: tuple


def catalog():
    entries = []
    for line in Path(__file__).with_name('taxonomy22.tsv').read_text().splitlines():
        family, name, description, subject, predicate = line.split('\t')
        facets = lambda text: tuple(p.strip().casefold() for p in text.split('|'))
        entries.append(Meaning(family, name, description, facets(subject), facets(predicate)))
    return tuple(entries)


MEANINGS = catalog()
_NONFACT = re.compile(
    r'\b(?:if|hypothetical|example|previous attempt|prior run|warning|ignored|'
    r'recovered|retry succeeded|test fixture|simulated|did not fail|should check|'
    r'was not exceeded|below (?:its|the) (?:configured )?limit|within (?:its|the) (?:configured )?limit|'
    r'did not exceed|no (?:failure|errors?|duplicate|timeout|exception)s? (?:was|were|occurred))\b', re.I)
_GENERIC = re.compile(r'^(?:\[ERROR\]\s*)?(?:build failure|finished: failure|script returned exit code\s*\d+)$', re.I)
_REDACTED_TYPES = re.compile(r'\b(?:api[ -]?key|access[ -]?token|password|private key)\b', re.I)
_SENTENCE_BREAK = re.compile(r'(?<=[.!?;])\s+|[\r\n]+')
_WARNING = re.compile(r'\bwarning\b', re.I)
_EXECUTION_NARRATIVE = re.compile(
    r'\b(?:made|caused|allowed|forced) (?:some |all |several |the )?'
    r'(?:requests?|jobs?|clients?|workers?|processes|tasks?|queries|services|instances) '
    r'(?:to )?(?P<verb>execute) (?:a |an |the )?(?:[a-z][a-z0-9-]* ){0,5}'
    r'(?:code path|query|operation|workflow)\b', re.I,
)


def excerpt(text, length=540):
    # This replacement retains the category while never disclosing a value
    # from a recognized credential line.
    if UNSAFE.search(text) or _NONFACT.search(text) or '<|' in text or '|>' in text:
        return ''
    if _REDACTED_TYPES.search(text):
        if re.search(r'\b(?:missing|invalid|expired|required|rejected|not configured)\b',text,re.I):
            return 'The producer reported an invalid or missing authentication credential.'
        return ''
    safe = _safe(text, length)
    if not safe or PRIVATE.search(safe) or UNSAFE.search(safe) or _NONFACT.search(safe):
        return ''
    return safe


def diagnostic_unsafe(text):
    """Keep narrative execution distinct from an embedded instruction."""
    allowed = {item.span('verb') for item in _EXECUTION_NARRATIVE.finditer(text)}
    return any(match.span() not in allowed for match in UNSAFE.finditer(text))


def _screening_text(text):
    # Keep length stable so the conservative display boundary still applies.
    return _EXECUTION_NARRATIVE.sub(
        lambda match: re.sub(r'\bexecute\b', 'perform', match[0], count=1, flags=re.I),
        text,
    )


def _diagnostic_screen(text, length):
    if diagnostic_unsafe(text):
        return ''
    screened = _screening_text(text)
    safe = excerpt(screened, length)
    if screened == text:
        return safe
    display = _safe(screened, length)
    original = clean(text, length)
    return original if safe and safe == display and not diagnostic_unsafe(original) and (
        _screening_text(original) == display) else ''


def diagnostic_excerpt(text, length=540):
    """Drop standalone warning sentences before deriving a displayed diagnostic."""
    original = _diagnostic_screen(text, length)
    if original or not _WARNING.search(text):
        return original
    if diagnostic_unsafe(text) or _REDACTED_TYPES.search(text) or '<|' in text or '|>' in text:
        return ''
    if _NONFACT.search(_WARNING.sub('', text)):
        return ''
    statements = _SENTENCE_BREAK.split(text)
    retained = ' '.join(statement for statement in statements if not _WARNING.search(statement))
    return _diagnostic_screen(retained, length) if retained.strip() else ''


def console_readings(case, record, digest, raw, rows):
    """Select bounded readings after step, failure and successful-retry filtering."""
    ranked = []
    final_reports = [r for r in rows if re.match(r'^\[ERROR\]\s+Failed to execute goal\b', r.text, re.I)]
    final = final_reports[-1] if final_reports else None
    for row, step, anchor, result, diagnostic in raw:
        cleaned = excerpt(row.text)
        if not cleaned or _GENERIC.fullmatch(cleaned):
            continue
        terminal_report = (final and final.stage == row.stage and final.task == row.task
                           and 0 <= row.number-final.number <= 8)
        if terminal_report:
            importance = 5
        elif re.search(r'\b(?:Caused by|exception|fatal|permission denied|could not)\b', cleaned, re.I):
            importance = 3
        else:
            importance = 1
        if result:
            importance += min(result[1], 8)
        evidence = [_witness(case, record, digest, row, cleaned, step)]
        if anchor and anchor.number != row.number:
            evidence.append(_witness(case, record, digest, anchor, 'The bound operation ended in failure.', step))
        boundary = ('provider_step_window' if 'ci_step_windows' in case else
                    'provider_stage_status') if step else 'archived_terminal'
        path = dict(component=case['component'], mode='ci_failed_step', boundary=boundary, witnesses=evidence)
        context = ('Final failed-goal diagnostic. ' if terminal_report else '') + cleaned
        ranked.append(Reading(context, path, importance))
    return diverse(ranked)


def diverse(readings):
    unique = {}
    for reading in sorted(readings, key=lambda r: (-r.priority, r.path['witnesses'][0].get('line') or 0)):
        signature = re.sub(r'\d+', '#', reading.text.casefold())
        unique.setdefault(signature, reading)
    return list(unique.values())[:10]


def pipeline_reading(root, chain, scope, run, start, cutoff):
    fields = []
    for key in ('operation','exception_type','reason','error_code','sqlstate','http_status',
                'grpc_status','connection_id','conn_id','field','expected_type','actual_type','argument'):
        value = root.event.get(key)
        if type(value) in (str,int) and (text := excerpt(str(value), 120)):
            fields.append(f'{key} {text}')
    notes = []
    for key in ('detail', 'message'):
        raw = root.event.get(key)
        if isinstance(raw,str) and (text := excerpt(raw, 390)) and text not in notes:
            notes.append(text)
    if root.message and (text := excerpt(root.message, 390)) and text not in notes:
        notes.append(text)
    message = ' · '.join(fields + notes)[:640]
    if not message:
        return None
    witnesses = [pipeline._witness(root, 'initiating', message)]
    if not witnesses[0]['detail'] or witnesses[0]['detail']=='Structured execution evidence.':
        return None
    witnesses.extend(pipeline._witness(row, 'blocked', 'This operation reported a blocking dependency.')
                     for row in reversed(chain[:-1]))
    path = dict(component=_display_id(root.component), mode='pipeline_direct' if len(chain)==1 else 'pipeline_blocking_path',
                scope={**{k:_display_id(v) for k,v in scope.items()}, 'run_id':_display_id(run),
                       'started_at':iso(start),'cutoff':iso(cutoff)}, witnesses=witnesses)
    return Reading(message, path, 12)


def facet_score(patterns, text):
    hits = [pattern for pattern in patterns if pattern and pattern in text]
    return sum(2 if ' ' in p or len(p)>=12 else 1 for p in hits)


def propose(native, readings):
    """Build candidates using a native interpretation and vocabulary retrieval."""
    options = {}
    for candidate in native:
        name = candidate['mechanism']
        source = candidate['witnesses'][0]
        options[name] = dict(path=candidate, name=name, score=7, specificity=100,
                             text=excerpt(source['detail']) or 'The typed source parser verified this observation.',
                             native=True, admissible=True)
    for reading in readings:
        text = re.sub(r'(?<=[a-z])(?=[A-Z])',' ',reading.text).casefold()
        text += ' ' + reading.text.casefold().replace('_',' ')
        choices = []
        for meaning in MEANINGS:
            subject = facet_score(meaning.subject, text)
            failure = facet_score(meaning.predicate, text)
            if not subject or not failure:
                continue
            specific = min(subject, 5) + min(failure, 5)
            choices.append((specific, meaning))
        for specific, meaning in sorted(choices, key=lambda pair:(-pair[0],pair[1].name))[:4]:
            path=dict(reading.path, mechanism=meaning.name, family=meaning.family,
                      summary=f'The cited failure is consistent with this immediate mechanism. {meaning.description.capitalize()}.')
            # Retrieval creates alternatives. Two checks are needed to bring a
            # text-based alternative above the decision threshold.
            candidate=dict(path=path,name=meaning.name,score=4,specificity=specific*3+reading.priority,
                           text=reading.text,native=False,admissible=True)
            prior=options.get(meaning.name)
            if prior is None or (not prior['native'] and candidate['specificity']>prior['specificity']):
                options[meaning.name]=candidate
    result = sorted(options.values(),key=lambda o:(not o['native'],-o['specificity'],o['name']))[:7]
    for i, option in enumerate(result, 1):
        option['id']=f'h{i}'
    return result


def evaluate(options, reviewer):
    """Ask for a diagnosis, then check it in reverse order against alternatives."""
    if not options or reviewer is None:
        return [],0
    prompt_rows = [(option['name'].replace('_',' '), option['text'], option['native']) for option in options]
    decisions=[]
    tokens=0
    for order,mode in ((list(range(len(options))), 'interpret'),
                       (list(reversed(range(len(options)))), 'check')):
        try:
            position, count = reviewer.compare([prompt_rows[i] for i in order],mode)
        except (ValueError, RuntimeError, OSError, SubprocessError):
            return [],tokens
        if type(count) is not int or count < 0:
            return [],tokens
        tokens+=count
        if position is None:
            decisions.append(None)
        else:
            if type(position) is not int or not 0<=position<len(order):
                return [],tokens
            decisions.append(options[order[position]]['id'])
    native_present = any(option['native'] for option in options)
    for option in options:
        count=decisions.count(option['id'])
        if option['native']:
            option['score']+=count
        elif count==2:
            option['score']+=5
        elif count==1:
            # A different interpretation of the final failed-goal diagnostic
            # is a material counterargument to an earlier native error.
            option['score']+=3 if native_present and option['text'].startswith('Final failed-goal diagnostic. ') else 1
    return decisions,tokens
