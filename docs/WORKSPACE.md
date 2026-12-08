# zSec integration in the Zephyr workspace

zSec is installed as a shared library in zAuth, zAdmin, zAudit, zCloud, zSync, zStorage and zDeploy. The shared editor client uses its TypeScript error codes, so zDoc, zSheets, zCAD and zCAD3D receive consistent security feedback. zCloud also maps these codes in its file browser.

## Enforcement points

| Component | Integration |
|---|---|
| zAuth | zSec verifies RS256 access JWT signatures, issuer, audience, time claims and key headers. Live identity and membership queries stay in zAuth. Session cookies, CSRF, login and MFA still use the existing zAuth implementation. |
| zAdmin and zAudit | Shared JWT verification and exact user/machine permission checks. Existing live zAuth membership checks, company roles, machine identities and tenant allowlists continue to apply. HTTP JSON is bounded and duplicate keys and non-finite numbers are rejected before mutations. |
| zCloud | Shared HTTP validation and response headers, strict zAdmin policy responses, safe upload filenames, bounded writes to temporary upload storage and validated audit event construction. Existing company-bound workspace checks and revision concurrency guards remain authoritative. |
| zAdmin and zCloud workers | Events are created once and committed in existing transactional outboxes. zSec validates the persisted payload and the delivery acknowledgment. Retries retain the event ID and event timestamp. |
| zSync | Every registered Socket.IO handler validates the decoded payload tree before its existing ticket, project, revision, resource and operation checks. Limits are consistent with the existing one-million-byte transport limit. |
| zStorage SDK | JSON object writes and reads use shared finite-number, string, nesting and node validation. Object bytes and binary B-rep serialization are preserved. |
| zDeploy | Shared bounded JSON validation, response headers and generated correlation IDs. The existing loopback Host/Origin checks, mutation token, OS keyring and AWS secret controls continue to apply. |
| Editor frontends | Shared SDK maps zSec error codes to sign-in, permission, payload-size and temporary-dependency messages. Backend checks authorize every operation. |

All integrated Flask APIs issue server-generated X-Correlation-ID headers. Shared validation errors return a code and the same correlation_id. Existing endpoint-specific error messages continue to be returned by their original handlers.

## Installation

Keep zSec-clone alongside the consuming checkouts. Use Python 3.11+, Node 22+ and Docker Compose 2.24.4+ with BuildKit. Install each service's requirements from its documented working directory so editable sibling paths resolve correctly.

Linux examples follow. On Windows use the venv's Scripts/python.exe in place of bin/python.

```sh
cd zCloud-clone/backend
.venv/bin/python -m pip install -r requirements.txt
```

zCloud's Python environment also runs the workspace's zSync entry. Refresh zDeploy's environment from zDeploy-clone with `.venv/bin/python -m pip install -r requirements.txt`. Standalone zSync environments need their own requirements refreshed. For the standalone zStorage SDK, install zSec before or alongside the SDK.

```sh
python -m pip install -e ../zSec-clone/python -e '.[test]'
```

From zSec-clone/typescript run `npm install` to build the private TypeScript package. Then run `npm install` in zSync-clone/client, zCloud-clone/frontend and each editor frontend. The TypeScript package's prepare script builds its exported dist files. Windows checkouts need these same sibling paths and installation steps.

zAuth, zAdmin and zAudit Compose builds now provide the named build context zsec, pointing at the sibling Python package. Rebuild and restart those entries through zDeploy. Native zCloud, zSync and zDeploy processes need restarting after their dependency update. zSec has no port, database, service credentials or dashboard service entry.

For manual Docker builds, supply the same named context. For example, from zAdmin-clone use `docker build --build-context zsec=../zSec-clone/python .`. From zAuth-clone/backend the context path is ../../zSec-clone/python.

Development uses editable sibling packages. Production packaging should install a reviewed pinned zSec wheel into each image and publish the TypeScript package to the intended private registry. No external registry or deployment target is configured by this integration.

## Compatibility and limits

Formula strings, LaTeX, CAD data and passwords are preserved. Human filename validation is confined to uploaded display filenames. Uploaded object keys retain their existing file UUID and asset UUID hierarchy. JSON validation rejects duplicate keys, non-finite floats, NUL characters and invalid Unicode.

zAuth, zAdmin, zAudit and zDeploy use 128 KiB JSON request limits. zCloud retains its configured ZCLOUD_MAX_UPLOAD_BYTES limit, default 256 MiB, and supports JSON nesting to depth 128 with two million nodes. zStorage uses the same 256 MiB/depth-128/two-million-node JSON bounds. zSync keeps its one-million-byte framing limit and validates decoded payloads to depth 128 and 200,000 nodes. These are validation limits, with no string rewriting of engineering content.

TokenVerifier.verify_claims is used only at backend boundaries that resolve identity and membership independently. It verifies cryptographic access-token claims without requiring a company claim. TokenVerifier.verify and require_auth continue to require tenant-bound principals. JWKS outages fail closed. Auth0 access JWTs must include an RS256 kid header and cannot supply their own remote key URLs.

Rate limiting, malware scanning, database RLS and HTML rendering remain application-specific integration decisions. RedisRateLimiter and HTML helpers are available from zSec. The integration does not globally enable them. zSync continues to use its signed tickets and does not continuously revalidate live membership on an established socket. zSec adds no MFA or retention enforcement beyond the existing authoritative implementations.

## Verification

Run zSec's Python tests from its python directory with `python -m pytest -q`, and TypeScript tests from its typescript directory with `npm test`. Run each consuming backend's existing test suite and the editor frontend builds. zCloud's browser_storage.mjs uses its own data and explicitly disables interactive frontend authentication during the isolated storage test. Live sign-in still uses your configured Auth0 tenant.
