class SecurityError(Exception):
    """Public errors contain fixed codes, never raw payloads or credentials."""
    status = 400
    code = 'invalid_request'

class InvalidInput(SecurityError):
    pass

class TooLarge(SecurityError):
    status = 413
    code = 'payload_too_large'

class UnsupportedMedia(SecurityError):
    status = 415
    code = 'unsupported_media_type'

class Unauthenticated(SecurityError):
    status = 401
    code = 'authentication_required'

class Forbidden(SecurityError):
    status = 403
    code = 'forbidden'

class RateLimited(SecurityError):
    status = 429
    code = 'rate_limited'

class Unavailable(SecurityError):
    status = 503
    code = 'security_dependency_unavailable'
