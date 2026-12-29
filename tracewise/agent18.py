"""Evaluate a model's proposed category against witnessed operation and impact."""
from datetime import timedelta
from math import exp
import re

from . import agent11, agent13, agent17, relations17
from .bridge import Sources
from .data import instant, require
from .playbooks import BOOKS

# Operational readings and outcomes can form a grounded explanation even if
# the chosen family has no prewritten vocabulary match.
OPERATIONAL_STATE=re.compile(
    r'(?:\b(?:exhaust\w*|throttl\w*|expired|revoked|rejected|denied|incompatib\w*|'
    r'incorrect|mismatch\w*|inconsisten\w*|deadlock\w*|saturat\w*|overwrit\w*|'
    r'duplicat\w*|crash\w*|misconfig\w*|deadlock\w*|cancel\w*|rebuild\w*|'
    r'withdraw\w*|refused|unreadable|disabled|no longer present|cycled)\b|'
    r'\b(?:wait\w* on|waiting for)\b.{0,42}\block\w*\b|'
    r'\b(?:column|field|route|tables?|counts?|measurement|allocation)\b.{0,40}'
    r'\b(?:missing|different|exceed\w*|lower|higher|does not|no longer|returned)\b|'
    r'\b(?:several|both|all|multiple)\b.{0,42}\b(?:went offline|unreachable|failed)\b|'
    r'\b(?:output|usage|content|data|records?)\b.{0,50}\b(?:wrong|nonsense|incorrect|missing|lost|'
    r'out of range|incoherent|unexpected|absent|incomplete)\b|'
    r'\b(?:failure|error) (?:during|while|when)\b|'
    r'\b(?:load|pressure|backlog|queue|latency|traffic|request rate)\b.{0,45}'
    r'\b(?:piled up|soared|orders of magnitude|exceed\w*|not processed|fell behind|'
    r'fell to zero|no longer|stale|not drain\w*)\b)',
    re.I
)
REPEATED_OUTCOME=re.compile(r'^(?:the |a )?(?:request|operation|service|system) (?:failed|timed out|returned 50[0-9])[.!]?$',
                            re.I)

def scoped_pair(facts, paths, target, refs):
    observed, effect = (facts[key] for key in refs)
    if observed['message']==effect['message'] or not agent13.compatible(observed['event'],effect['event']):
        return False
    if observed['prior'] or observed['control'] or (observed['after'] and observed['onset'] is not None):
        return False
    if not (effect['symptom'] or effect['control']) or effect['prior']:
        return False
    lead, dependent = observed['component'],effect['component']
    if dependent not in paths.get(lead,()) or target not in paths.get(lead,()):
        return False
    if not OPERATIONAL_STATE.search(observed['message']) or REPEATED_OUTCOME.fullmatch(observed['message']):
        return False
    if observed['changed'] and not observed['symptom'] and not effect['control']:
        return False
    return True

class Diagnosis(agent17.Diagnosis):
    def prepare(self,case):
        self.critic18=[]
        return super().prepare(case)

    def compare(self,ranked,named,events,when,current,latest,target,paths,leaf,broken,conflict,step,missing,routes):
        result, status=super().compare(ranked,named,events,when,current,latest,target,paths,leaf,broken,conflict,step,missing,routes)
        if (result or not self.final or broken or conflict or leaf or not self.reader or
            not self.alternatives17 or len(self.packet17)<2 or self.d['qwen']):
            return result,status
        cutoff=self.cutoff+timedelta(hours=2)
        facts=relations17.collect(events,current,latest,paths,self.stale16,self.active,self.cutoff)
        refs,lines=agent17.evidence16.packet(facts,target,cutoff)
        if refs!=self.packet17:
            return result,status
        for choice in self.alternatives17[:2]:
            key=('critic',choice['family'],*lines)
            if key not in self.reviews:
                self.reviews[key]=self.reader.check_support(lines,choice)
            checked=self.reviews[key]
            support=[refs[i] for i in checked['indices']]
            closed=len(support)==2 and scoped_pair(facts,paths,target,support)
            # Keep at least one shared reference across proposal and review.
            overlap=bool(set(support)&set(choice['model_refs']))
            accepted=closed and overlap
            self.critic18.append(dict(family=choice['family'],refs=support,scoped=closed,overlap=overlap,accepted=accepted))
            if not accepted:
                continue
            anchor=facts[support[0]]
            unit=anchor['component']
            component=self.names[unit]
            family=choice['family']
            # A qualified alternative from the deterministic pass remains a
            # conflict. No model override in this branch.
            if any(opts['qualified'] and opts['family']!=family for opts in self.mechanisms17):
                self.critic18[-1]['accepted']=False
                continue
            candidate=dict(family=family,component=component,score=3.12,
                refs=support+[routes],sources=['semantic','qwen'],specific=True,independent=True,
                active=anchor['symptom'],history_only=False,weak=False,linked=False,
                qualified=True,factors=['Reviewed operational state and compatible affected operation'])
            others=[r for r in self.candidates if (r['component'],r['family'])!=(component,family)]
            self.candidates=[candidate]+others
            self.mechanisms17=[r for r in self.mechanisms17 if (r['component'],r['family'])!=(component,family)]
            self.mechanisms17.append(dict(family=family,component=component,refs=support,qualified=True,
                                           basis='Mechanism and impact reviewed within the same run'))
            denom=exp(2.54)+sum(exp(r['score']) for r in self.candidates)
            self.d['unknown_probability']=exp(2.54)/denom
            self.d['ranking']=[]
            for r in self.candidates:
                r['probability']=exp(r['score'])/denom
                self.d['ranking'].append({k:r[k] for k in ('family','component','probability','refs','factors')})
            self.proposal16=dict(family=family,model_refs=support,support_refs=support,
                component=component,used=True,prompt_sha256=self.review16['digest'])
            self.d['qwen']=[dict(family=family,refs=[support[0]],role='cause',accepted=True,
                                 digest=self.review16['digest'])]
            choice['status']='corroborated'
            self.review16['choice']=choice['choice']
            self.decision16='Reviewed likely mechanism'
            named[unit,family]=support
            missing.append(BOOKS[family].seek)
            step('Cross-check likely mechanism','A scoped operational observation and a separate effect support review of this hypothesis.',support)
            return {(unit,family):(1,support)},False
        return result,status

    def verify_report(self,report,lean):
        super().verify_report(report,lean)
        report['diagnosis18']=dict(review=self.critic18,policy='Scoped mechanism and separate effect')
        report['release']='1.8.0'
        report['diagnosis_profile']='review18'


def investigate(case,sources=Sources(),lean='auto',*,withdraw=False,reviewer=None):
    case=agent11.adapt(case)
    cutoff=instant(case['at'])
    for key in ('events','operations'):
        case[key]=[row for row in case.get(key,[]) if
                   max(instant(row['at']),instant(row.get('observed_at',row['at'])))<=cutoff]
    planner=Diagnosis(reviewer)
    report=agent11.investigate(case,sources,lean,withdraw=withdraw,planner=planner)
    require(len(planner.passes)==1+len(report['withdrawals']),'Missing withdrawal checks')
    for row,(formal,location) in zip(report['withdrawals'],planner.passes[1:]):
        row.update(evidence_checked=formal,location=location,location_changed=location!=planner.passes[0][1])
    usage=report['usage']
    usage['qwen_calls']=len(planner.reviews)
    for key in ('prompt_tokens','completion_tokens'):
        usage[key]=sum(row[key] for row in planner.reviews.values())
    usage['tokens']=usage['prompt_tokens']+usage['completion_tokens']
    if planner.reviews:
        usage['model']=reviewer.spec['repo']+' Q4_K_M'
    return report
