from .auth import Principal
from .errors import Forbidden
from .validation import uuid_text

def require_resource(principal: Principal, *, resource_tenant: str, allowed: bool) -> str:
    tenant = principal.require_tenant(resource_tenant)
    if allowed is not True:
        raise Forbidden()
    return tenant

def set_local_tenant(db, principal: Principal, tenant_id: str) -> str:
    """Call inside a PostgreSQL transaction with actual FORCE RLS policies and non-bypass role."""
    tenant = principal.require_tenant(tenant_id)
    db.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
    return tenant

def object_key(principal: Principal, tenant_id: str, resource_id: str, version_id: str) -> str:
    tenant = principal.require_tenant(tenant_id)
    return f'{tenant}/{uuid_text(resource_id)}/{uuid_text(version_id)}'
