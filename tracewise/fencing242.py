"""Recognize a rejected stale writer from one scoped terminal receipt."""
import re

from .inquiry import CONTEXT, HEDGE, UNSAFE


MECHANISM = 'STALEWRITERFENCING'
FAULT = (
    'pipeline', 'stale_writer_fencing',
    'The write was rejected because its presented generation was older than the active writer generation. '
    'The reason the writer became stale remains unverified.',
)
_WRITER = re.compile(r'\b(?:writers?|producers?|publishers?|publishing|publication|commits?|writes?|append)\b', re.I)
_FENCE = re.compile(r'\b(?:fenced|fencing (?:token|check|guard|gate|validation)|write fence|writer fence)\b', re.I)
_REJECTION = re.compile(r'\b(?:reject\w*|refus\w*|abort\w*|denied|fenced|blocked|mismatch)\b', re.I)
_STALE_WRITER = re.compile(r'\b(?:stale|outdated|superseded|obsolete)\s+(?:writer|producer|publisher)\b', re.I)
_ORDERED_REJECTION = re.compile(
    r'\b(?:older than|less than|lower than|below|behind)\s+(?:the\s+)?'
    r'(?:current|active|authoritative|required|coordinator|leader)\b', re.I,
)
_NOT_FENCED = re.compile(r'\b(?:not|never)\s+(?:been\s+)?fenced\b|\bno\s+fencing\s+(?:occurred|applied)\b', re.I)
_NON_OBSERVED = re.compile(
    r'\b(?:no|not|never|if|maybe|possible|hypothetical|warning|runbook|example|prior run|previous attempt|'
    r'historical|unrelated|ignored|recovered|retry succeeded|postmortem|would|might|could)\b', re.I,
)
_DIMENSION = r'epoch|generation|fencing[- ](?:token|sequence)|fence[- ](?:token|sequence)|term'
_CONTEXT = r'(?:writer|producer|publisher|lease|transaction|coordinator|leader)'
_NUMBER = r'(?P<value>[0-9]{1,19})(?!\w|[.,][0-9])'
_VALUE = r'\s*(?:(?:is|was|at|of|[:=])\s*)?' + _NUMBER
_TEXT_PAIR = {
    'presented': (
        re.compile(r'\b(?:presented|submitted|supplied|requested|received|held|retained|incoming|client|attempt(?:ed)?)'
                   r'(?:\s+' + _CONTEXT + r')?\s+(?P<unit>' + _DIMENSION + r')' + _VALUE, re.I),
        re.compile(r'\b(?:writer|producer|publisher|worker|client)\s+'
                   r'(?:retained|held|used|sent|presented|submitted|provided|supplied|attempted with|had)\s+'
                   r'(?:an? |its |the )?(?P<unit>' + _DIMENSION + r')' + _VALUE, re.I),
    ),
    'active': (
        re.compile(r'\b(?:current|active|authoritative|required|coordinator|leader)'
                   r'(?:\s+' + _CONTEXT + r')?\s+(?P<unit>' + _DIMENSION + r')' + _VALUE, re.I),
        re.compile(r'\b(?:coordinator|leader|controller|fence)\s+'
                   r'(?:holds|held|expects|expected|requires|required|enforces|enforced|has|had|is at)\s+'
                   r'(?:an? |its |the )?(?P<unit>' + _DIMENSION + r')' + _VALUE, re.I),
    ),
}
_WRITER_VALUE = re.compile(
    r'\b(?:writer|producer|publisher)\s+(?P<unit>' + _DIMENSION + r')' + _VALUE, re.I,
)
_FIELDS = {
    'epoch': (
        ('presented_epoch', 'submitted_epoch', 'supplied_epoch', 'requested_epoch', 'request_epoch',
         'writer_epoch', 'producer_epoch', 'worker_epoch', 'held_epoch', 'attempt_epoch'),
        ('current_epoch', 'active_epoch', 'current_writer_epoch', 'active_writer_epoch',
         'required_epoch', 'leader_epoch', 'coordinator_epoch', 'expected_epoch', 'expected_writer_epoch'),
    ),
    'generation': (
        ('presented_generation', 'submitted_generation', 'supplied_generation', 'requested_generation',
         'writer_generation', 'producer_generation', 'worker_generation', 'held_generation',
         'client_generation', 'observed_generation', 'actual_generation'),
        ('current_generation', 'active_generation', 'current_writer_generation', 'active_writer_generation',
         'required_generation', 'leader_generation', 'coordinator_generation', 'expected_generation'),
    ),
    'token': (
        ('presented_fencing_token', 'submitted_fencing_token', 'supplied_fencing_token', 'writer_fencing_token',
         'presented_fence_token', 'writer_fence_token'),
        ('current_fencing_token', 'active_fencing_token', 'required_fencing_token', 'expected_fencing_token',
         'current_fence_token', 'active_fence_token'),
    ),
    'term': (
        ('presented_term', 'writer_term', 'submitted_term', 'held_term'),
        ('current_term', 'active_term', 'leader_term', 'required_term'),
    ),
}
_FORCED = {'FENCED', 'REJECTED', 'STALE', 'STALE_WRITER', 'STALE_GENERATION', 'REJECTED_STALE_GENERATION'}


def related_code(code):
    """This recognizes the vocabulary of codes, never a verdict by itself."""
    if code in ('FENCED', 'FENCEDEPOCH', 'FENCEDLEADEREPOCH', 'STALEEPOCH', 'STALEGENERATION',
                'INVALIDPRODUCEREPOCH', 'PRODUCERFENCEDEXCEPTION'):
        return True
    roles = ('WRITER', 'PRODUCER', 'PUBLISH', 'LEASE', 'COMMIT', 'TOKEN', 'EPOCH', 'GENERATION', 'TERM')
    return any(role in code for role in roles) and (
        'FENC' in code or (('STALE' in code or 'SUPERSEDED' in code)
                           and any(field in code for field in ('EPOCH', 'GENERATION', 'TERM')))
    )


def _ordinal(value):
    if isinstance(value, str) and re.fullmatch(r'[0-9]{1,19}', value, re.ASCII):
        value = int(value)
    return value if type(value) is int and 0 <= value <= 2**63-1 else None


def _from_fields(doc):
    for unit, (presented, active) in _FIELDS.items():
        supplied = [{_ordinal(doc[key]) for key in names if key in doc}
                    for names in (presented, active)]
        if any(values for values in supplied):
            yield unit, *supplied


def _from_text(text, *, explicit_roles=False):
    active = [hit for expression in _TEXT_PAIR['active'] for hit in expression.finditer(text)]
    presented = [hit for expression in _TEXT_PAIR['presented'] for hit in expression.finditer(text)]
    if explicit_roles:
        # An explicit qualifier owns the value in 'submitted leader term 7'.
        presented = [hit for hit in presented if not any(
            other.span('value') == hit.span('value') and other.start() < hit.start() for other in active)]
        active = [hit for hit in active if not any(
            other.span('value') == hit.span('value') and other.start() < hit.start() for other in presented)]
    # A writer/current contrast marks the unqualified writer value as the
    # attempt's value. Exclude any numbers already marked as current.
    if _ORDERED_REJECTION.search(text):
        active_values = {hit.span('value') for hit in active}
        presented.extend(hit for hit in _WRITER_VALUE.finditer(text)
                         if hit.span('value') not in active_values)
    left, right = {}, {}
    for observed, side in ((presented,left),(active,right)):
        for hit in observed:
            unit = hit['unit'].casefold()
            if unit.startswith('fenc'):
                unit = 'token'
            side.setdefault(unit,set()).add(_ordinal(hit['value']))
    return [(unit, left.get(unit,set()), right.get(unit,set())) for unit in left.keys() | right.keys()]


def evidence(event, notes, error_symbols):
    """A known state mismatch needs both ordered roles in the same receipt."""
    operation = re.sub(r'[-_.:/]+', ' ', str(event.get('operation','')))[:140]
    writer = bool(_WRITER.search(operation)) or any(
        any(part in code for part in ('PRODUCER','WRITER','PUBLISH','COMMIT'))
        for code in error_symbols if related_code(code)
    )
    contexts = [event]
    if isinstance(event.get('fencing'),dict):
        contexts.append(event['fencing'])
    structured = [row for doc in contexts for row in _from_fields(doc)]
    structured_fence = any(
        value.upper().strip().replace(' ','_') in _FORCED
        for doc in contexts for key in ('fence_status','fence_result','fencing_status',
                                       'fencing_result','fencing_decision','decision','result')
        if isinstance(value := doc.get(key),str)
        and (doc is not event or key not in ('decision','result'))
    )
    typed_writer = any(key.startswith(('writer_', 'producer_')) for key, _ in event.items()
                       if key in ('writer_epoch','producer_epoch','writer_generation','producer_generation',
                                  'writer_fencing_token','writer_fence_token','writer_term'))
    structured_fence = (writer or typed_writer) and (
        structured_fence or any(related_code(symbol) for symbol in error_symbols)
    )
    observations = []
    textual_fence = False
    for text in notes:
        if len(text)>1000 or any(rule.search(text) for rule in (CONTEXT,HEDGE,UNSAFE)):
            continue
        if _NOT_FENCED.search(text):
            return None
        if _NON_OBSERVED.search(text):
            continue
        shares_writer = writer or _WRITER.search(text)
        if shares_writer and _REJECTION.search(text) and (
            _FENCE.search(text) or _STALE_WRITER.search(text) or _ORDERED_REJECTION.search(text)
        ):
            textual_fence = True
        observations.extend(_from_text(text))
    if not (structured_fence or textual_fence):
        return None
    rows = structured + observations
    pairs = {(unit, next(iter(presented)), next(iter(active)))
             for unit, presented, active in rows if len(presented)==len(active)==1}
    if len(pairs)!=1:
        return None
    unit, observed, current = pairs.pop()
    if observed is None or current is None or observed >= current:
        return None
    if any(key!=unit or not presented <= {observed} or not active <= {current}
           for key,presented,active in rows):
        return None
    unit = 'fencing token' if unit == 'token' else unit
    detail = f'The terminal fence rejected the presented {unit} below the active {unit}'
    return detail + (f' ({observed} < {current}).' if current < 100_000_000 else '.')

