"""Zephyr shared backend security primitives; no runtime microservice."""
from .auth import AuthConfig, Principal, TokenVerifier
from .errors import SecurityError, InvalidInput, Forbidden, Unauthenticated, TooLarge, UnsupportedMedia, Unavailable, RateLimited
from .validation import Limits, StrictModel, parse_json, validate, uuid_text, check_json_tree
from .sanitization import display_name, escape_html_text, sanitize_rich_html, redact
from .tenancy import require_resource, set_local_tenant, object_key
from .flask import init_security, require_auth, validate_body
from .clients import AuditClient, PolicyClient, AuditEvent, PolicySettings, new_event
from .rate_limit import RedisRateLimiter

__all__ = [
    'AuthConfig', 'Principal', 'TokenVerifier', 'SecurityError', 'InvalidInput',
    'Forbidden', 'Unauthenticated', 'TooLarge', 'UnsupportedMedia', 'Unavailable',
    'RateLimited', 'Limits', 'StrictModel', 'parse_json', 'validate', 'uuid_text',
    'check_json_tree', 'display_name', 'escape_html_text', 'sanitize_rich_html',
    'redact', 'require_resource', 'set_local_tenant', 'object_key', 'init_security',
    'require_auth', 'validate_body', 'AuditClient', 'PolicyClient', 'AuditEvent',
    'PolicySettings', 'new_event', 'RedisRateLimiter',
]
