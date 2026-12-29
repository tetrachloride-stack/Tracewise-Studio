"""Ask a separate constrained question about the evidence for a diagnosis."""
import re
from time import perf_counter

from .review17 import Reviewer as TimelineReviewer
from .qwen14 import PRIVATE, WORDS
from .inquiry import UNSAFE

NAMES={letter:name for name,letter in WORDS.items()}
CRITIC=(
    'Audit a candidate explanation of a service incident. The user supplies records and a proposed category. '
    'Decide whether a lead record describes a specific failing operation or observed mechanism '
    'and a second distinct record describes the affected operation or a matched control. '
    'Do not treat a generic failure, a coincident deployment, or two descriptions of the same symptom as a mechanism. '
    'Do not infer a mechanism absent from the records. Return Unclear when a rival cause is equally plausible. '
    'Return Grounded followed by the mechanism row and the affected-operation or control row '
    'only if the category is a likely explanation in this scope. This is a tentative review.'
)

class Reviewer(TimelineReviewer):
    def check_support(self,lines,choice):
        if not 2<=len(lines)<=12 or any(UNSAFE.search(s) or PRIVATE.search(s) or '\n' in s or len(s)>205 for s in lines):
            raise ValueError('Invalid evidence review input')
        ids='0123456789ab'[:len(lines)]
        joined='\n'.join(f'{key} {value}' for key,value in zip(ids,lines))
        category=NAMES[choice['choice']]
        prompt=(
            '<|im_start|>system\n'+CRITIC+'<|im_end|>\n<|im_start|>user\n'
            'Candidate category '+category+'\n'+joined+'<|im_end|>\n<|im_start|>assistant\nDecision:'
        )
        citations=' | '.join('"'+k+'," ['+ids.replace(k,'')+']' for k in ids)
        grammar=self.grammar.from_string(f'root ::= " Unclear" | " Grounded " ({citations})',verbose=False)
        with self.lock:
            start=perf_counter()
            out=self.model.create_completion(
                prompt=prompt,grammar=grammar,temperature=0,seed=7,max_tokens=10,
                repeat_penalty=1.,stream=False,
            )
            elapsed=round(1000*(perf_counter()-start),3)
        text=out['choices'][0]['text'].strip()
        if text=='Unclear':
            refs=[]
        else:
            match=re.fullmatch(r'Grounded ([0-9ab]),([0-9ab])',text)
            if not match or match[1]==match[2]:
                raise ValueError('Malformed evidence decision')
            refs=[ids.index(match[k]) for k in (1,2)]
        return dict(indices=refs,elapsed_ms=elapsed,**out['usage'])
