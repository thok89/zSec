from __future__ import annotations
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping
from urllib.parse import urlsplit
import jwt
from .errors import Unauthenticated, Forbidden, InvalidInput, Unavailable
from .validation import uuid_text

@dataclass(frozen=True)
class AuthConfig:
    issuer: str
    audience: str
    org_claim: str = 'https://zephyr.example/company_id'
    service_identities: Mapping[str,str] = field(default_factory=dict)
    service_tenants: Mapping[str,frozenset[str]] = field(default_factory=dict)
    def __post_init__(self):
        url = urlsplit(self.issuer)
        if url.scheme != 'https' or not url.hostname or url.username or url.password or url.query or url.fragment or not self.issuer.endswith('/') or not self.audience or not self.org_claim:
            raise ValueError('trusted HTTPS issuer with trailing slash, audience and company claim required')
        identities = dict(self.service_identities)
        if any(not isinstance(k,str) or not k or not isinstance(v,str) or not v for k,v in identities.items()):
            raise ValueError('invalid service mapping')
        tenants = {}
        for k, values in self.service_tenants.items():
            if k not in identities or not isinstance(values,(list,tuple,set,frozenset)):
                raise ValueError('invalid service tenant mapping')
            tenants[k] = frozenset('*' if v == '*' else uuid_text(v) for v in values)
        object.__setattr__(self,'service_identities',MappingProxyType(identities))
        object.__setattr__(self,'service_tenants',MappingProxyType(tenants))

@dataclass(frozen=True)
class Principal:
    subject: str
    tenant_id: str | None
    scopes: frozenset[str]
    service: str | None = None
    allowed_tenants: frozenset[str] = frozenset()
    def require(self, *scopes: str, machine: bool = False) -> None:
        if bool(self.service) != machine or not set(scopes).issubset(self.scopes):
            raise Forbidden()
    def require_tenant(self, tenant_id: str) -> str:
        tenant = uuid_text(tenant_id)
        if self.service:
            if tenant not in self.allowed_tenants and '*' not in self.allowed_tenants:
                raise Forbidden()
        elif self.tenant_id != tenant:
            raise Forbidden()
        return tenant

class TokenVerifier:
    def __init__(self, config: AuthConfig, *, key_resolver=None, leeway: int = 15):
        if type(leeway) is not int or not 0 <= leeway <= 120:
            raise ValueError('invalid JWT clock leeway')
        self.leeway = leeway
        self.config = config
        self.jwks = jwt.PyJWKClient(config.issuer + '.well-known/jwks.json', timeout=5, lifespan=300)
        self.resolve_key = key_resolver or (lambda token: self.jwks.get_signing_key_from_jwt(token).key)
    def from_header(self, header: str) -> Principal:
        if not isinstance(header,str) or not header.startswith('Bearer ') or len(header) > 16384:
            raise Unauthenticated()
        token = header[7:]
        if not token or any(c.isspace() for c in token):
            raise Unauthenticated()
        return self.verify(token)
    def verify_claims(self, token: str) -> dict:
        """Verified access claims for identity authorities that resolve live membership separately."""
        if not isinstance(token,str) or not token or len(token)>16377:
            raise Unauthenticated()
        try:
            header = jwt.get_unverified_header(token)
            if header.get('alg') != 'RS256' or not isinstance(header.get('kid'),str) or not 1 <= len(header['kid']) <= 256 or any(k in header for k in ('jku','jwk','x5u','crit')):
                raise Unauthenticated()
            claims = jwt.decode(token, self.resolve_key(token), algorithms=['RS256'], issuer=self.config.issuer,
                audience=self.config.audience, options={'require':['exp','iat','sub','iss','aud']}, leeway=self.leeway)
        except jwt.PyJWKClientConnectionError:
            raise Unavailable() from None
        except (jwt.PyJWTError, ValueError, TypeError):
            raise Unauthenticated() from None
        subject = claims['sub']
        scope = claims.get('scope','')
        if not isinstance(subject,str) or not subject or len(subject)>200 or any(ord(c)<32 for c in subject) or not isinstance(scope,str):
            raise Unauthenticated()
        return claims

    def verify(self, token: str) -> Principal:
        claims = self.verify_claims(token)
        subject = claims['sub']
        scope = claims.get('scope', '')
        scopes = frozenset(scope.split())
        service = self.config.service_identities.get(subject)
        if service:
            # Exact trusted machine subjects; require Auth0 client-credentials convention.
            if claims.get('gty') != 'client-credentials' and not subject.endswith('@clients'):
                raise Forbidden()
            return Principal(subject,None,scopes,service,self.config.service_tenants.get(subject,frozenset()))
        if claims.get('gty') == 'client-credentials' or subject.endswith('@clients'):
            raise Forbidden()
        try:
            tenant = uuid_text(claims.get(self.config.org_claim))
        except InvalidInput:
            raise Forbidden() from None
        return Principal(subject,tenant,scopes)
