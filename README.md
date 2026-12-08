# zSec v0.1.0

The sibling Zephyr projects are integrated. See [workspace installation and enforcement points](docs/WORKSPACE.md).

Shared security libraries for the Zephyr ecosystem. This is a library monorepo, not a network service. Python is authoritative for backend enforcement; TypeScript is for UI validation only.

## Quick start

Python 3.11+:

```sh
python -m pip install -e './python[flask,html,redis,dev]'
cd python
python -m pytest
```

Node 22+:

```sh
cd typescript
npm install
npm test
```

Use a pinned reviewed wheel or commit in consuming repositories. The TypeScript package is initially private and intended for local/workspace use; remove `private` only when configuring an authenticated private registry. No remote repository or registry is configured. See `examples/` and `docs/` for integration guidance.

## Backend surface

| Module | Function |
|---|---|
| validation | strict Pydantic schemas; duplicate JSON keys, size/depth/node limits, finite numbers, UUIDs |
| sanitization | display name normalization, HTML escaping, optional nh3 HTML allowlist, heuristic log redaction |
| auth | RS256 Auth0 JWT verification, exact scopes, user/machine separation, tenant binding |
| tenancy | resource-level checks, parameterized transaction-local tenant setting, generated object keys |
| files | safe display filenames, bounded streaming to quarantine, signature preflight |
| flask | request decorators, generic error envelopes, correlation IDs, response headers |
| clients | zAudit event construction and delivery, zAdmin versioned policy retrieval |
| rate_limit | atomic Redis fixed-window counters, fail-closed dependency handling |

## Flask integration

```python
from flask import Flask, g
from pydantic import Field
from zsec import AuthConfig, TokenVerifier, StrictModel, init_security, require_auth, validate_body

app = Flask(__name__)
init_security(app, TokenVerifier(AuthConfig(
    issuer='https://YOUR_AUTH0_DOMAIN/', audience='https://api.zephyr.example'
)))

class FormulaInput(StrictModel):
    formula: str = Field(min_length=1, max_length=2048)

@app.post('/formula/validate')
@require_auth('sheets:write')
@validate_body(FormulaInput)
def validate_formula(payload):
    # Schema validation is not formula evaluation or resource authorisation.
    return {'tenant_id': g.security.tenant_id, 'length': len(payload.formula)}
```

Configure real issuer, audience, verified company claim and exact machine identities. Do not use an ID token or trust a client-provided company ID. Use separate audiences where practical; scope checks are always required. Do not use `Principal` constructed from user input. The token resolver hook is for trusted test/configuration code only.

## Important boundaries

- This package does not issue tokens, manage accounts or own memberships. zAuth remains authoritative. JWT scopes/claims can become stale; revocation and membership revalidation need an explicit zAuth integration and short token lifetimes.
- zAdmin retrieval does not itself enforce MFA, idle sessions, sharing or retention. Each authoritative service enforces these decisions. Fail closed on unavailable policy where required. No default permissive policy is supplied.
- zAudit delivery is not a transaction or durable queue. Persist events in an application database outbox in the same transaction as business changes, retry outside that transaction, monitor failures. Only approved metadata is accepted. Never log document content or tokens.
- zSec does not provide general SQL sanitization. Bind values with the DB driver; allowlist identifiers. Tenant helpers do not create RLS policies or protect unrelated queries.
- Bearer-only Flask middleware is not a cookie session or CSRF solution. Set explicit CORS origins, TLS, proxy/body limits, WAF, and app-specific CSP at deployment. Never enable arbitrary credentialed CORS. Add independent CSRF protection for cookie-authenticated routes.
- No generic URL fetcher is provided. Internal client origins must come from trusted deployment configuration, not requests. Use network egress controls and separate allowlisted fetch infrastructure for user-supplied URLs (DNS/IP validation, redirect and re-resolution controls).
- File magic checks are only preflight. Use malware scanning, format parsing, archive bomb controls and quarantine before publishing. Do not use a user filename as a storage path. No archive extraction is supplied.
- No homemade cryptography or key storage. Use TLS and managed KMS/secrets infrastructure. Never put service credentials in a frontend package.
- Do not globally remove special characters from formulas, LaTeX, CAD data or passwords. Use application-specific schemas and output encoding for the actual rendering context. JSON numbers requiring exact engineering precision should use explicitly defined decimal-string schemas.
- Redis limiter is fixed-window and permits bursts across boundaries. Configure edge limits too; use authenticated identity and trusted proxy handling. Redis service must be secured and monitored.
- Redaction is heuristic and is not a data-loss prevention guarantee. Use an explicit logging allowlist.
- No compliance certification, external security review, live Auth0, Redis, PostgreSQL, zAudit or zAdmin integration tests are claimed.
