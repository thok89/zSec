from __future__ import annotations
from datetime import datetime, timezone
from uuid import uuid4
from urllib.parse import urlsplit
from typing import Literal, Annotated, Callable
import re
import httpx
from pydantic import Field, StringConstraints, field_validator
from .validation import StrictModel, uuid_text, parse_json, validate, Limits
from .errors import InvalidInput, Unavailable, SecurityError
from .auth import Principal

Identifier = Annotated[str, StringConstraints(pattern=r'^[A-Za-z0-9_.:-]{1,120}$')]
Short = Annotated[str, StringConstraints(min_length=1,max_length=200)]
Number = Annotated[int, Field(ge=0, le=2147483647)]

class EventMetadata(StrictModel):
    changed_fields: Annotated[list[Identifier], Field(max_length=30)] | None = None
    reason_code: Identifier | None = None
    request_id: Identifier | None = None
    policy_version: Number | None = None
    review_status: Identifier | None = None
    source_version: Identifier | None = None
    count: Number | None = None

class AuditEvent(StrictModel):
    event_id: str
    company_id: str
    actor_id: Short
    action: Identifier
    resource_type: Identifier
    resource_id: Short | None = None
    outcome: Literal['success','failure','denied'] = 'success'
    severity: Literal['info','warning','critical'] = 'info'
    occurred_at: str
    correlation_id: str | None = None
    metadata: EventMetadata = Field(default_factory=EventMetadata)
    @field_validator('event_id','company_id','correlation_id')
    @classmethod
    def ids(cls,v):
        return uuid_text(v) if v is not None else None
    @field_validator('actor_id','resource_id')
    @classmethod
    def text_fields(cls,v):
        if v is not None and (not v.strip() or any(ord(c)<32 for c in v)):
            raise ValueError('invalid identifier')
        return v
    @field_validator('occurred_at')
    @classmethod
    def timestamp(cls,v):
        from datetime import timedelta
        dt = datetime.fromisoformat(v.replace('Z','+00:00'))
        if dt.tzinfo is None or dt > datetime.now(timezone.utc)+timedelta(minutes=5):
            raise ValueError('invalid timestamp')
        return dt.astimezone(timezone.utc).isoformat()

def new_event(principal: Principal, tenant_id: str, *, action: str, resource_type: str, resource_id: str | None = None,
              outcome: str = 'success', severity: str = 'info', correlation_id: str | None = None,
              metadata: dict | None = None) -> AuditEvent:
    return validate(AuditEvent, {'event_id':str(uuid4()),'company_id':principal.require_tenant(tenant_id),
        'actor_id':principal.subject,'action':action,'resource_type':resource_type,'resource_id':resource_id,
        'outcome':outcome,'severity':severity,'correlation_id':correlation_id,
        'occurred_at':datetime.now(timezone.utc).isoformat(),'metadata':metadata if metadata is not None else {}})

class PolicySettings(StrictModel):
    require_mfa: bool
    external_sharing_enabled: bool
    session_idle_minutes: Annotated[int, Field(ge=5,le=1440)]
    access_review_interval_days: Annotated[int, Field(ge=1,le=365)]
    audit_retention_days: Annotated[int, Field(ge=90,le=3650)]

class PolicyVersion(StrictModel):
    version: Annotated[int,Field(ge=0,le=2147483647)]
    settings: PolicySettings
    changed_by: str | None = None
    created_at: str | None = None

class ServiceClient:
    """Configured endpoint only. Never pass an end-user URL or access token as base/token provider."""
    def __init__(self, base_url: str, token_provider: Callable[[],str], *, allow_insecure_dev: bool=False, transport=None):
        url = urlsplit(base_url)
        if (url.scheme != 'https' and not (allow_insecure_dev and url.scheme=='http')) or not url.hostname or url.username or url.password or url.query or url.fragment or url.path not in ('','/'):
            raise ValueError('trusted service origin required')
        self.base = base_url.rstrip('/')
        self.token_provider = token_provider
        self.http = httpx.Client(timeout=5,follow_redirects=False,trust_env=False,transport=transport)
    def close(self):
        self.http.close()
    def _request(self, method, path, *, body=None, accepted=(200,)):
        try:
            token = self.token_provider()
            if not isinstance(token,str) or not token or len(token)>16377 or any(c.isspace() for c in token):
                raise Unavailable()
            with self.http.stream(method,self.base+path,json=body,headers={'Authorization':'Bearer '+token,'Accept':'application/json'}) as r:
                if r.status_code not in accepted:
                    raise Unavailable()
                chunks = bytearray()
                for chunk in r.iter_bytes(chunk_size=8192):
                    chunks.extend(chunk)
                    if len(chunks)>128*1024:
                        raise Unavailable()
                return parse_json(bytes(chunks))
        except (httpx.HTTPError, SecurityError, ValueError, TypeError):
            raise Unavailable() from None

class AuditClient(ServiceClient):
    def deliver(self, event: AuditEvent):
        """Deliver a persisted outbox event; retry with the identical ID and payload."""
        if not isinstance(event,AuditEvent):
            raise InvalidInput()
        result = self._request('POST','/api/v1/events',body=event.model_dump(mode='json',exclude_none=True),accepted=(200,201))
        if not isinstance(result,dict) or result.get('event_id') != event.event_id or type(result.get('duplicate')) is not bool:
            raise Unavailable()
        return result

class PolicyClient(ServiceClient):
    def fetch(self, principal: Principal, tenant_id: str) -> PolicyVersion:
        tenant = principal.require_tenant(tenant_id)
        data = self._request('GET',f'/api/v1/internal/companies/{tenant}/policy')
        try:
            return validate(PolicyVersion,data)
        except InvalidInput:
            raise Unavailable() from None
