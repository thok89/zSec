"""Example only: run with real Auth0 configuration; no persistent resources."""
import json
import os
from flask import Flask, g
from pydantic import Field
from zsec import AuthConfig, TokenVerifier, StrictModel, init_security, require_auth, validate_body

class FormulaInput(StrictModel):
    formula: str = Field(min_length=1,max_length=2048)

def create_app():
    app = Flask(__name__)
    config = AuthConfig(issuer=os.environ['JWT_ISSUER'],audience=os.environ['JWT_AUDIENCE'],
        org_claim=os.getenv('JWT_ORG_CLAIM','https://zephyr.example/company_id'),
        service_identities=json.loads(os.getenv('SERVICE_IDENTITIES_JSON','{}')),
        service_tenants=json.loads(os.getenv('SERVICE_TENANTS_JSON','{}')))
    init_security(app,TokenVerifier(config))
    @app.post('/api/v1/formula/preflight')
    @require_auth('sheets:write')
    @validate_body(FormulaInput)
    def preflight(payload):
        return {'tenant_id':g.security.tenant_id,'formula_length':len(payload.formula)}
    return app
