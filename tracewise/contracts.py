"""Compile explicit source measurements to observations. No eval or SQL."""
import operator
from .data import array, require, node, number, clean, instant

OPS = {'eq':operator.eq,'lte':operator.le,'gte':operator.ge,'lt':operator.lt,'gt':operator.gt}
SIGNS = {'eq':'=','lte':'<=','gte':'>=','lt':'<','gt':'>'}
def apply_contracts(c):
    if not isinstance(c,dict): return c
    events=[{k:v for k,v in e.items() if not k.startswith('_')} if isinstance(e,dict) else e
            for e in array(c.get('events',[]),250)]
    for x in array(c.get('checks',[]),64):
        require(isinstance(x,dict),'Expected a structured measurement')
        op=x.get('operator')
        require(isinstance(op,str) and op in OPS,'Unsupported comparison')
        raw_field=node(x.get('field'))
        field=clean(raw_field,80)
        required=number(x.get('required'))
        observed=x.get('observed')
        cutoff=x.get('at',c.get('at'))
        instant(cutoff)
        event={'component':node(x.get('component')),'at':cutoff}
        if 'run_id' in x: event['run_id']=node(x['run_id'])
        if observed is None or x.get('complete') is not True:
            event.update(kind='warning',_incomplete=True,_property=(raw_field,op,required,x.get('version')),detail=f'Measurement of {field} is incomplete.')
        else:
            passes=OPS[op](number(observed),required)
            event.update(kind='info' if passes else 'quality',
                         _property=(raw_field,op,required,x.get('version')), _passed=passes,
                         expected=f'{field} {SIGNS[op]} {required}',actual=f'{field} = {observed}',
                         detail='Passed the declared check.' if passes else 'Breached the declared check.')
        events.append(event)
    return {**c,'events':events}
