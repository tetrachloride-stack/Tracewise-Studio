"""Validate scoped parser measurements before falling back to a suite total.

Each accepted fact needs a failed producer, a format-specific parser identity
and a single, unitless, strict inequality. Never infer that the configured
limit should be changed or that the input that exceeded it is correct.
"""
import re

_failure = re.compile(
    r'^(?:\[(?:[\w.:-]+)\]\s+)?(?:failed:|fatal:|error:|\[error\]|caused by:)|'
    r'^\[error\]\s|^(?:[\w$]+\.)+\w+(?:Exception|Error)\b', re.I)
_disqualify = re.compile(
    r'\b(?:warning|info|debug|sample|demonstration|example|allow(?:ed)?|would|may|might|'
    r'if|expected|ignoring|ignored|recovered|unrelated|resolved|previous|historical|'
    r'not|never|optional|test fixture|mock|succeeded|passed|counterexample)\b', re.I)
_producers = {
    'xml': re.compile(r'\b(?:SAXParseException|XMLStreamException|XMLSyntaxError|JAXP\d+|XML parser)\b', re.I),
    'json': re.compile(r'\b(?:JsonParseException|JsonReaderException|JsonException|JSON parser|JsonMappingException)\b', re.I),
    'yaml': re.compile(r'\b(?:YAMLException|YamlParseException|YAML parser)\b', re.I),
}
_measure = re.compile(
    r'\b(?:nesting\s+|element\s+|document\s+)?depth\s*(?:of|is|=|:)?\s*'
    r'(?P<quote>["\x27]?)(?P<value>[0-9]{1,9})(?P=quote)\s+(?:that\s+)?'
    r'(?:exceeds?|exceeded|is (?:above|greater than)|>)\s+(?:the\s+)?'
    r'(?:configured\s+)?(?:max(?:imum)?(?:\s+(?:allowed|nesting))?\s+)?(?:depth\s+)?'
    r'(?:limit|maximum|max)\s*(?:of|is|=|:)?\s*(?P<q>["\x27]?)(?P<limit>[0-9]{1,9})(?P=q)'
    r'(?=$|[.,;)](?:\s|$)|\s+(?:set by|for|configured by)\b)', re.I)

def parser_depth(message):
    if not _failure.search(message) or _disqualify.search(message):
        return None
    producers = [name for name, regex in _producers.items() if regex.search(message)]
    matches = list(_measure.finditer(message))
    if len(producers) != 1 or len(matches) != 1:
        return None
    observed, limit = (int(matches[0][name]) for name in ('value', 'limit'))
    if limit <= 0 or observed <= limit:
        return None
    fmt = producers[0]
    return ('config', fmt+'_depth_limit_exceeded',
            f'The {fmt.upper()} parser reported depth {observed} above its limit of {limit}. '
            'The reason for the nesting remains unknown.', message, 7)
