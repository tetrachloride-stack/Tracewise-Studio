"""Read-only queries over a captured execution, one target or receipt at a time."""
from dataclasses import dataclass
from pathlib import Path
import json

from . import pipeline20 as pipeline
from .data import clean, instant, node, require
from .retrieval19 import Record, _identity
from .scope_pipeline22 import _in_window, _terminal

MAX_INPUT = 8 * 1024 * 1024
MAX_RECORDS = 256


def _object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), 'Duplicate fields in input')
    return obj


def bounded_json(path):
    with Path(path).open('rb') as stream:
        payload = stream.read(MAX_INPUT+1)
    require(len(payload) <= MAX_INPUT, 'Investigation input exceeds 8 MiB')
    return json.loads(payload, object_pairs_hook=_object,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Non-finite value')))


@dataclass(frozen=True)
class Item:
    record: Record
    document: dict
    review: dict | None


class BundleSource:
    """Satisfy native-style scoped reads from exported, immutable records."""

    def __init__(self, bundle):
        require(isinstance(bundle, dict) and isinstance(bundle.get('alert'), dict), 'An alert is required')
        self.alert = dict(bundle['alert'])
        require('source_records' not in self.alert and not any(
                self.alert.get(key) for key in ('logs','events','operations','traces','runs','changes')),
                'Place execution evidence in the catalog')
        cutoff = instant(self.alert['at'])
        node(self.alert['id'])
        node(self.alert['run_id'])
        node(self.alert['component'])
        self.scope, self.start = pipeline._scope(self.alert, cutoff)
        self.cutoff = cutoff
        self.edges = pipeline._edge_bounds(self.alert)
        rows = bundle.get('records')
        require(isinstance(rows, list) and len(rows)<=MAX_RECORDS,'Supply at most 256 source records')
        self._records = {}
        self.unclocked_records = 0
        for document in rows:
            record = Record.parse(document)
            require(record.id not in self._records, 'Duplicate evidence record identifier')
            record = _terminal(record) if record.purpose in ('failure','trace','change') else record
            review = document.get('review')
            if review is not None:
                require(isinstance(review,dict) and isinstance(review.get('kind'),str)
                        and isinstance(review.get('fields'),dict), 'Review facts must be structured')
            self._records[record.id] = Item(record,document,review)
            if 'observed_at' not in document:
                self.unclocked_records += 1
        metadata=bundle.get('meta',{})
        require(isinstance(metadata,dict),'Bundle metadata must be an object')
        self.metadata=metadata

    def scoped(self, item, metadata=False):
        r = item.record
        # Recorded time is not an observation time. Older readers can parse
        # such records, but they cannot establish point-in-time evidence here.
        if not ('observed_at' in item.document and r.run==self.alert['run_id']
                and r.case_id in (None,self.alert['id'])
                and r.observed<=self.cutoff and r.recorded<=r.observed and r.comparison_run is None):
            return False
        if r.purpose in ('failure','trace','change'):
            return _in_window(r,self.alert,self.scope,self.start,self.cutoff)
        if not metadata:
            return False
        return r.component==self.alert['component'] and all(
            r.event.get(key,value)==value for key,value in self.scope.items())

    def outcome(self):
        valid = []
        for item in self._records.values():
            r = item.record
            if not self.scoped(item,metadata=True) or r.component!=self.alert['component']:
                continue
            if not pipeline._fits_target(r,self.alert['component'],self.scope) or r.purpose=='ci_log':
                continue
            if pipeline._state(r.event) or r.purpose=='control' or r.event.get('native_jenkins'):
                valid.append(item)
        return valid

    def blocking_outcome(self, affected):
        """Follow a unique native pointer with a time-valid dependency."""
        child = affected.record
        pointers = pipeline._pointer_refs(child)
        if not pointers:
            return [], bool(pointers is None)
        matches = []
        for key,value in pointers:
            group = [item for item in self._records.values()
                     if self.scoped(item) and item.record.purpose in ('failure','trace')
                     and item.record.event.get(key)==value and pipeline._state(item.record.event)]
            if len(group)!=1:
                return [],True
            matches.append(group[0])
        origin = matches[0]
        if any(x.record.id!=origin.record.id for x in matches):
            return [],True
        if pipeline._state(origin.record.event)!='failed' or not pipeline._depth_link(child,origin.record,self.edges):
            return [],True
        return [origin],False

    def diagnostics(self, affected):
        if affected is None:
            return [item for item in self._records.values()
                    if item.record.purpose=='ci_log' and self.scoped(item,metadata=True)]
        r = affected.record
        operation = {key:r.event[key] for key in pipeline._IDENTIFIERS if key in r.event}
        return [item for item in self._records.values() if self.scoped(item)
                and item.record.component==r.component and item.record.purpose in ('failure','trace')
                and all(item.record.event.get(key)==value for key,value in operation.items())
                and (item.record.id==r.id or not pipeline._state(item.record.event))]

    def causal_receipts(self, affected, diagnostics):
        """Describe the binding and clock checks for reportable diagnostic receipts."""
        if affected is None:
            return []
        terminal = affected.record
        rows = []
        for item in diagnostics:
            record = item.record
            direct = record.id == terminal.id
            same_operation = any(
                all(terminal.event.get(key) is not None and record.event.get(key) == terminal.event[key]
                    for key in pair)
                for pair in (('attempt_id', 'operation_id'), ('trace_id', 'span_id'))
            )
            linked = (not direct and record.purpose in ('trace', 'failure')
                      and not pipeline._state(record.event) and same_operation)
            rows.append({
                'id': record.id,
                'binding': 'failed_terminal' if direct else 'linked_diagnostic',
                'terminal_id': terminal.id,
                'recorded_at': record.recorded,
                'observed_at': record.observed,
                'clock_known': 'observed_at' in item.document,
                'in_time': self.start <= record.recorded <= record.observed <= self.cutoff,
                'scoped': self.scoped(item) and record.component == terminal.component,
                'terminal_failure': direct and pipeline._state(terminal.event) == 'failed',
                'linked': linked,
            })
        return rows

    def changes(self, affected):
        if affected is None:
            return []
        r=affected.record
        return [item for item in self._records.values() if self.scoped(item)
                and item.record.component==r.component and
                item.record.purpose=='change' and item.record.recorded<=r.recorded
                and all(item.record.event.get(key)==value for key,value in r.event.items()
                        if key in pipeline._IDENTIFIERS)]

    def summary(self):
        result = {key:clean(self.alert[key],120) for key in ('id','component','at')}
        result['title']=clean(self.metadata.get('title') or self.alert.get('title') or self.alert['component'],110)
        result['note']=clean(self.metadata.get('note') or self.metadata.get('provenance') or 'Execution evidence bundle',190)
        result['kind']=clean(self.metadata.get('kind') or 'bundle',50)
        return result
