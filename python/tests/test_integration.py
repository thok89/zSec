import jwt
import pytest
from flask import Flask
from cryptography.hazmat.primitives.asymmetric import rsa
from datetime import datetime, timezone, timedelta
from zsec import AuthConfig, TokenVerifier, Forbidden, Unauthenticated, Limits, init_security


def test_claims_can_use_live_membership_without_weakening_principal_tenancy():
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    config=AuthConfig('https://example.auth0.com/','api')
    verifier=TokenVerifier(config,key_resolver=lambda _:key.public_key())
    now=datetime.now(timezone.utc)
    claims=dict(sub='auth0|owner',iss=config.issuer,aud='api',iat=now,exp=now+timedelta(minutes=5))
    token=jwt.encode(claims,key,algorithm='RS256',headers={'kid':'test'})
    assert verifier.verify_claims(token)['sub']=='auth0|owner'
    with pytest.raises(Forbidden):verifier.verify(token)
    with pytest.raises(Unauthenticated):verifier.verify_claims(token+'broken')


def test_shared_http_validation_precedes_business_changes():
    app=Flask(__name__)
    init_security(app,json_limits=Limits(max_bytes=1024))
    changes=[]
    @app.post('/save')
    def save():
        from flask import request
        changes.append(request.get_json())
        return {'saved':True}
    client=app.test_client()
    for data in ['{"formula":"=A1","formula":"=B1"}', '{"value":NaN}', '[1,2]']:
        result=client.post('/save',data=data,content_type='application/json')
        assert result.status_code==400
        assert result.headers['X-Correlation-ID']==result.json['correlation_id']
    assert changes==[]
    assert client.post('/save',json={'formula':'=SUM(A1:A3)*2+β','latex':r'\frac{x}{2}'}).status_code==200
    assert changes[0]['formula']=='=SUM(A1:A3)*2+β'
