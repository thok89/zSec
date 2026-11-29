import html
import re
import unicodedata
from .errors import InvalidInput

def display_name(value: object, max_length: int = 200) -> str:
    """NFC for human-readable labels only; never apply to source, formulas or passwords."""
    if not isinstance(value, str):
        raise InvalidInput()
    value = unicodedata.normalize('NFC', value).strip()
    if not value or len(value) > max_length or any(unicodedata.category(c) in {'Cc','Cf','Cs'} for c in value):
        raise InvalidInput()
    return value

def escape_html_text(value: str) -> str:
    """For HTML text / quoted attribute contexts, NOT JavaScript, CSS or URLs."""
    return html.escape(value, quote=True)

def sanitize_rich_html(value: str, max_length: int = 100_000) -> str:
    if not isinstance(value, str) or len(value) > max_length:
        raise InvalidInput()
    import nh3  # optional, fails closed if not installed
    return nh3.clean(value, tags={'p','br','strong','em','b','i','u','ul','ol','li','blockquote','code','pre','a'},
                     attributes={'a': {'href','title'}}, url_schemes={'https','mailto'}, link_rel='noopener noreferrer')

# Heuristic defense in depth; never log arbitrary request bodies.
_SECRET = re.compile(r'password|passwd|secret|token|authorization|cookie|api.?key|private.?key|credential', re.I)
def redact(value: object, *, depth: int = 0) -> object:
    if depth >= 12:
        return '[REDACTED]'
    if isinstance(value, dict):
        return {str(k): '[REDACTED]' if _SECRET.search(str(k)) else redact(v, depth=depth+1) for k,v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v, depth=depth+1) for v in value]
    if isinstance(value, str):
        if re.search(r'(?i)\bbearer\s+\S+|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|-----BEGIN .*PRIVATE KEY-----', value):
            return '[REDACTED]'
        return value
    if value is None or type(value) in (bool,int,float):
        return value
    return '[REDACTED]'
