# Integration boundaries and migration

The workspace integration has been checked against the sibling zAuth, zAdmin, zAudit, zCloud, zSync, zStorage and zDeploy checkouts. See WORKSPACE.md for the implemented enforcement points. The exact URLs are `/api/v1/events` and `/api/v1/internal/companies/{company_id}/policy`. Confirm deployed versions before changing code.

## Adopt incrementally

1. Install zSec alongside existing backend modules. Do not delete working security code before equivalence testing.
2. Configure `AuthConfig` using the existing `JWT_ISSUER`, `JWT_AUDIENCE`, `JWT_ORG_CLAIM`, `SERVICE_IDENTITIES_JSON` and `SERVICE_TENANTS_JSON`. Map only trusted machine subjects; `*` is explicit global tenant access and should rarely be used. zAudit uses `audit:ingest`; zAdmin policy reads use `admin:policy:read`. Separate client credentials by service.
3. Replace JSON body validation one route at a time. Define schemas locally and test malformed, large, unauthorised and cross-tenant requests. Do not replace application-level ACL logic with a tenant check.
4. For zCloud/zStorage, resolve authoritative resource ownership before reads/writes; use UUID-derived keys and actual database RLS if feasible. Implement resource ACL checks even for same-tenant access.
5. For zSync, apply `check_json_tree`/`validate` to decoded Socket.IO event payloads, authenticate connections, re-check membership per sensitive event, enforce server-owned room membership, payload caps and sequence/idempotency. Reject arbitrary event names. Disconnect/revalidate revoked sessions. Socket.IO framing limits and replay handling are not implemented here.
6. For zDoc/zSheets/zCAD/zCAD3D, keep formula, equation and geometry validation in each service. Bound computation cost, nested structures and decompression. Escape document output for its target format.
7. Connect policy decisions to existing enforcement points. A fresh `PolicyClient.fetch()` returns strict settings and a version. For caching, define maximum staleness and fail-closed behavior per security decision. MFA requires trusted authentication evidence from zAuth; idle time requires authoritative server-side session tracking; retention must respect legal holds.
8. Construct audit events once with `new_event`, persist serialized payload in the same DB transaction as the change, then deliver by a worker. Never recreate the event ID during retries. For denied actions without a business transaction, write to a separate durable security queue. Do not fake actor IDs or use arbitrary request metadata.

## Mapping to SOC 2

CC6: access verification, tenant boundaries, validation and file controls. CC7: audit events, failure handling and rate limiting. CC8: CI tests and versioned package distribution. These are supporting technical mechanisms only. Control design, ownership, operational evidence, independent reviews and actual deployment verification remain necessary.

## Comparison checklist

- Strict vs coercive validation, nested unknown fields, duplicate JSON keys, finite numbers, payload limits.
- Context-specific sanitization versus blanket stripping; exact engineering strings preserved.
- Signature, issuer, audience, time claims, exact permissions, machine identity separation.
- Tenant check on every resource, object-level ACLs, independent database constraints.
- Fail-closed behavior for critical dependencies; no fallback allow rules.
- Durable audit integration, event IDs, metadata allowlist, secure policy retrieval.
- Backwards-compatible migration, dependency pinning, package signing/provenance and CI security checks.
