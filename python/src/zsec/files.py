from .errors import InvalidInput, TooLarge, UnsupportedMedia
from .sanitization import display_name

_SIGNATURES = {'application/pdf': b'%PDF-', 'image/png': b'\x89PNG\r\n\x1a\n', 'image/jpeg': b'\xff\xd8\xff', 'application/zip': b'PK\x03\x04'}

def safe_filename(value: str) -> str:
    name = display_name(value, 255)
    if name in {'.','..'} or any(c in name for c in '/\\:<>|?*"') or name.endswith(('.', ' ')):
        raise InvalidInput()
    if name.split('.')[0].upper().rstrip(' ') in {'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))}:
        raise InvalidInput()
    return name

def validate_upload_prefix(prefix: bytes, *, media_type: str, allowed: frozenset[str]) -> None:
    """Preflight only: not content parsing, malware detection, or archive safety."""
    sig = _SIGNATURES.get(media_type)
    if media_type not in allowed or sig is None or not isinstance(prefix,bytes) or not prefix.startswith(sig):
        raise UnsupportedMedia()

def copy_bounded(source, destination, *, max_bytes: int) -> int:
    """Copy to disposable quarantine; caller MUST discard partial output on any failure."""
    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError('positive limit required')
    count = 0
    while True:
        chunk = source.read(min(64*1024, max_bytes-count+1))
        if not chunk:
            return count
        count += len(chunk)
        if count > max_bytes:
            raise TooLarge()
        destination.write(chunk)
