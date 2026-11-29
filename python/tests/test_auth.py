from datetime import datetime, timezone, timedelta
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from zsec import *

ORG='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
OTHER='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
ISS='https://example.auth0.com/'
AUD='https://api.zephyr.example'
CLAIM='https://zephyr.example/company_id'
MACHINE='app@clients'
@pytest.fixture(scope='module')
def keys():
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    return key,key.public_key()
@pytest.fixture
def verifier(keys):
    return TokenVerifier(AuthConfig(ISS,AUD,service_identities={MACHINE:'zcloud'},service_tenants={MACHINE:frozenset({ORG})}),key_resolver=lambda _:keys[1])
def make(keys,**changes):
    now=datetime.now(timezone.utc)
    claims={'iss':ISS,'aud':AUD,'sub':'auth0|user','iat':now,'exp':now+timedelta(minutes=5),CLAIM:ORG,'scope':'files:read files:write'}
    claims.update(changes)
    return jwt.encode(claims,keys[0],algorithm='RS256',headers={'kid':'test'})

def test_valid_user(keys,verifier):
    p=verifier.from_header('Bearer '+make(keys));p.require('files:read');assert p.tenant_id==ORG
    with pytest.raises(Forbidden):p.require('admin:write')
    with pytest.raises(Forbidden):p.require('files:read',machine=True)

@pytest.mark.parametrize('changes',[{'iss':'https://wrong/'},{'aud':'other'},{'exp':1},{'iat':4102444800},{'scope':['files:read']},{'sub':''}])
def test_invalid_claims(keys,verifier,changes):
    with pytest.raises(Unauthenticated):verifier.verify(make(keys,**changes))

def test_wrong_signer(keys,verifier):
    wrong=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    with pytest.raises(Unauthenticated):verifier.verify(make((wrong,None)))
    token=jwt.encode({'sub':'a'},'test-secret'*4,algorithm='HS256',headers={'kid':'test'})
    with pytest.raises(Unauthenticated):verifier.verify(token)

def test_machine_permissions(keys,verifier):
    p=verifier.verify(make(keys,sub=MACHINE,gty='client-credentials',scope='audit:ingest'))
    p.require('audit:ingest',machine=True);assert p.require_tenant(ORG)==ORG
    with pytest.raises(Forbidden):p.require_tenant(OTHER)
    with pytest.raises(Forbidden):p.require('audit:ingest')
    with pytest.raises(Forbidden):verifier.verify(make(keys,sub='unknown@clients',gty='client-credentials'))
    with pytest.raises(Forbidden):verifier.verify(make(keys,**{CLAIM:None}))
