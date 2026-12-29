"""Per-investigation accounting for the authenticated local Dory transport."""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass

_ACTIVE = ContextVar('tracewise_usage', default=None)
_MODEL = 'Dory 2.0 4B'


@dataclass
class ModelUsage:
    requests: int = 0
    token_counts: int = 0
    completions: int = 0
    unknown_completions: int = 0
    input_tokens: int = 0
    output_tokens: int = 0

    def record(self, route, response, *, model_alias):
        self.requests += 1
        if route.endswith('/input_tokens'):
            self.token_counts += 1
            return
        if not route.endswith('/chat/completions'):
            return
        self.completions += 1
        usage = response.get('usage') if isinstance(response, dict) else None
        if isinstance(usage, dict) and response.get('model') == model_alias:
            incoming, outgoing, total = (usage.get(key) for key in (
                'prompt_tokens', 'completion_tokens', 'total_tokens',
            ))
            if (type(incoming) is int and incoming > 0 and type(outgoing) is int
                    and outgoing >= 0 and type(total) is int and total == incoming + outgoing):
                self.input_tokens += incoming
                self.output_tokens += outgoing
                return
        self.unknown_completions += 1

    def attach(self, report, reviewer):
        usage = report.setdefault('usage', {})
        if reviewer is None:
            return
        spec = reviewer.spec
        exact = self.unknown_completions == 0
        usage.update(
            model=_MODEL,
            model_status='not_called' if not self.completions else ('measured' if exact else 'partial'),
            model_source=spec['repo'],
            model_revision=spec['rev'],
            model_sha256=spec['sha256'],
            runtime_revision=spec['runtime_revision'],
            gpu_layers=spec['gpu_layers'],
            loops=spec['loops'],
            model_http_calls=self.requests,
            token_count_requests=self.token_counts,
            inference_calls=self.completions,
            unknown_usage_calls=self.unknown_completions,
            prompt_tokens=self.input_tokens if exact else None,
            completion_tokens=self.output_tokens if exact else None,
            tokens=(self.input_tokens + self.output_tokens) if exact else None,
            known_prompt_tokens=self.input_tokens,
            known_completion_tokens=self.output_tokens,
        )


@contextmanager
def capture():
    usage = ModelUsage()
    token = _ACTIVE.set(usage)
    try:
        yield usage
    finally:
        _ACTIVE.reset(token)


def record_transport(route, response, *, model_alias):
    usage = _ACTIVE.get()
    if usage is not None:
        usage.record(route, response, model_alias=model_alias)
