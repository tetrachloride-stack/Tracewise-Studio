"""Tracewise 1.6 incident diagnosis and read-only handoff."""
from datetime import timedelta
from math import exp

from . import agent11, agent15, guard16, evidence16
from .bridge import Sources
from .data import instant, require
from .playbooks import BOOKS

def unique(items):
    return list(dict.fromkeys(items))

class Diagnosis(agent15.Diagnosis):
    scalar_profile = 'v16'

    def __init__(self, reviewer):
        super().__init__(None)
        self.reader = reviewer
        self.reviews = {}

    def prepare(self, case):
        self.proposal16 = None
        self.decision16 = 'No corroborated incident'
        self.review16 = None
        return super().prepare(case)

    def bind(self, names, bad, stale):
        super().bind(names, bad, stale)
        self.stale16 = stale

    def compare(self, ranked, named, events, when, current, latest, target,
                paths, leaf, broken, conflict, step, missing, routes):
        args = (ranked, named, events, when, current, latest, target,
                paths, leaf, broken, conflict, step, missing, routes)
        if not self.final or broken or conflict or leaf:
            if self.final:
                self.decision16 = 'Verified blocking path' if leaf else 'Conflicting or incomplete execution identity'
            return super().compare(*args)

        cutoff = self.cutoff + timedelta(hours=2)
        facts = evidence16.observations(
            events, current, latest, paths, self.stale16, self.active, self.cutoff
        )
        if self.reader:
            refs, lines = evidence16.packet(facts, target, cutoff)
            if len(lines) >= 2:
                key = tuple(lines)
                if key not in self.reviews:
                    self.reviews[key] = self.reader.review(lines)
                self.review16 = self.reviews[key]
                proposal = self.review16
                self.proposal16 = dict(
                    family=proposal['family'], model_refs=[refs[i] for i in proposal['indices']],
                    prompt_sha256=proposal['digest'], support_refs=[], component=None, used=False,
                )

        # The inherited pass uses the old rules without Qwen. Its typed
        # witnesses remain eligible, and its text-only results become leads.
        old, _ = super().compare(*args)
        if old and next(iter(old.values()))[0] >= 3:
            self.decision16 = 'Typed execution witness'
            self._record_proposal(step)
            return old, False

        components = {name: node for node, name in self.names.items()}
        options = {}
        for candidate in self.candidates:
            pair = (components[candidate['component']], candidate['family'])
            row = dict(candidate)
            row['score'] = min(row['score'], 2.36)
            row['qualified'] = False
            options[pair] = row

        for family, unit, refs, score, explanation in evidence16.signals(facts, paths):
            key = (unit, family)
            prior = options.get(key)
            if prior is not None and (
                prior['score'] > score or
                (prior['score'] == score and len(prior['refs']) >= len(refs))
            ):
                continue
            primary = facts[refs[0]]
            options[key] = dict(
                family=family, component=self.names[unit], score=round(score, 5),
                refs=unique(refs + [routes]), sources=['comparison' if family == 'cloud' else 'semantic'],
                specific=True, independent=len(refs) > 1, active=refs[0] in self.active,
                history_only=False, weak=False,
                linked=bool(prior and prior.get('linked')),
                qualified=(not primary['unaligned'] or len(refs) >= 2),
                factors=[explanation],
            )

        proposal = self.proposal16
        possible = [r for r in options.values() if proposal and
                    r['family'] == proposal['family'] and r['qualified'] and
                    len(set(r['refs']) - {routes}) >= 2 and
                    len({facts[k]['message'] for k in r['refs'] if k in facts}) >= 2 and
                    set(r['refs']).intersection(proposal['model_refs'])]
        if possible:
            candidate = max(possible, key=lambda row: (row['score'], row['component']))
            same_unit = [
                ref for ref in candidate['refs']
                if ref in facts and self.names[facts[ref]['component']] == candidate['component']
            ]
            support = [ref for ref in candidate['refs'] if ref in facts]
            if same_unit:
                candidate['score'] = round(candidate['score'] + .28, 5)
                candidate['sources'] = unique(candidate['sources'] + ['qwen'])
                candidate['factors'] = candidate['factors'] + ['Independent model agrees with cited observations']
                proposal.update(used=True, support_refs=support, component=candidate['component'])
                self.d['qwen'] = [dict(family=proposal['family'], refs=same_unit, role='cause', accepted=True,
                                       digest=proposal['prompt_sha256'])]

        self._record_proposal(step)
        ranked_rows = sorted(options.values(), key=lambda row: (-row['score'], row['family'], row['component']))
        self.candidates = ranked_rows
        # Preserve a separate unresolved score for the comparison. This mass
        # represents a ranking weight, not a calibrated probability.
        unresolved = 2.53
        normalizer = exp(unresolved) + sum(exp(row['score']) for row in ranked_rows)
        self.d['unknown_probability'] = exp(unresolved) / normalizer
        self.d['ranking'] = []
        named.clear()
        for row in ranked_rows:
            row['probability'] = exp(row['score']) / normalizer
            self.d['ranking'].append({key: row[key] for key in ('family', 'component', 'probability', 'refs', 'factors')})
            named[(components[row['component']], row['family'])] = [ref for ref in row['refs'] if ref != routes]

        if not ranked_rows:
            self.decision16 = 'No verified mechanism in available observations'
            return {}, False
        winner = ranked_rows[0]
        runner = ranked_rows[1]['score'] if len(ranked_rows) > 1 else unresolved
        margin = winner['score'] - max(unresolved, runner)
        self.decision16 = 'Supported multi-observation hypothesis' if winner['independent'] else 'Explicit mechanism'
        if not winner['qualified'] or margin < .22:
            self.decision16 = 'Further evidence required'
            missing.append(BOOKS[winner['family']].seek)
            step('Withhold root cause', 'An explicit mechanism or clear lead over competing hypotheses is missing.', winner['refs'])
            return {}, False
        pair = (components[winner['component']], winner['family'])
        missing.append(BOOKS[winner['family']].seek)
        step('Compare mechanisms', self.decision16, winner['refs'])
        return {pair: (2 if winner['linked'] else 1, named[pair])}, False

    def _record_proposal(self, step):
        proposal = self.proposal16
        if proposal and proposal['model_refs']:
            reason = ('Cited facts overlap an independently supported group.' if proposal['used']
                      else 'Retained as an unverified suggestion for review.')
            step('Check independent model proposal', reason, proposal['model_refs'] + proposal['support_refs'])

    def verify_report(self, report, lean):
        super().verify_report(report, lean)
        report['version'] = '1.6.0'
        report['diagnosis16'] = dict(
            decision=self.decision16, model_proposal=self.proposal16,
            calibration='Historical 1.5 estimate is retained for compatibility. Decisions use evidence strength and separation.',
        )
        proposal = self.proposal16
        if self.reader:
            reviewed = self.review16
            spec = self.reader.spec
            report['qwen'] = dict(
                model=spec['repo'], revision=spec['rev'], sha256=spec['files'][0][2],
                shards=[row[2] for row in spec['files']], gpu_layers=0,
                runtime='llama-cpp-python ' + self.reader.version,
                choice=reviewed['choice'] if reviewed else None,
                status=('suggested' if proposal and proposal['used'] else 'abstained') if reviewed else 'skipped',
                role='cause' if proposal and proposal['used'] else None,
                refs=list(self.d['qwen'][0]['refs']) if self.d['qwen'] else [],
                suggestion='Independent timeline review is recorded in diagnosis16.',
                calls=int(bool(reviewed)),
                **{key: reviewed[key] if reviewed else 0 for key in (
                    'elapsed_ms', 'prompt_tokens', 'completion_tokens', 'total_tokens'
                )},
            )
        # Qualitative variants are leads. Reserve the strongest confidence
        # display for an explicit execution witness.
        if report['cause_status'] == 'likely' and report['family'] != 'unknown':
            report['confidence'] = 'low'
        report['group_verification'] = guard16.check(report, lean)


def investigate(case, sources=Sources(), lean='auto', *, withdraw=True, reviewer=None, catalog=None, ci_log=None):
    case = dict(case)
    if ci_log is not None or 'ci_log' in case:
        from .ci16 import with_ci_log, load_ci_log
        if ci_log is not None:
            require('ci_log' not in case, 'Specify only one CI log source')
            case['ci_log'] = load_ci_log(ci_log)
        case = with_ci_log(case)
    case = agent11.adapt(case)
    cutoff = instant(case['at'])
    probes = [dict(row) for row in case.get('probes', [])]
    if 'probes' in case:
        case['probes'] = probes
    for item in [case] + probes:
        for name in ('events', 'operations'):
            if name in item:
                item[name] = [row for row in item[name] if instant(row['at']) <= cutoff and
                              instant(row.get('observed_at', row['at'])) <= cutoff]
    if catalog:
        from .bridge import page
        records = list(case.get('catalog15', []))
        for row in page(catalog):
            if row.get('run_id') == case['run_id']:
                require(len(records) < 256, 'Too many same-run follow-up records')
                records.append(row)
        case['catalog15'] = records
    planner = Diagnosis(reviewer)
    report = agent11.investigate(case, sources, lean, withdraw=withdraw, planner=planner)
    require(len(planner.passes) == 1 + len(report['withdrawals']), 'Missing proof results')
    prior_location = planner.passes[0][1]
    for row, (verified, location) in zip(report['withdrawals'], planner.passes[1:]):
        row.update(evidence_checked=verified, location=location, location_changed=location != prior_location)
    usage = report['usage']
    usage['qwen_calls'] = len(planner.reviews)
    for field in ('prompt_tokens', 'completion_tokens'):
        usage[field] = sum(result[field] for result in planner.reviews.values())
    usage['tokens'] = usage['prompt_tokens'] + usage['completion_tokens']
    if planner.reviews:
        usage['model'] = reviewer.spec['repo'] + ' Q4_K_M'
    # Revalidate the returned report after usage and withdrawal bookkeeping.
    report['group_verification'] = guard16.check(report, lean)
    return report
