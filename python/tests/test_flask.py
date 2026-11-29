import pytest
flask=pytest.importorskip('flask')
from flask import g
from zsec import *
ORG='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
class Verifier:
    def from_header(self,header):
        if header!='Bearer test':raise Unauthenticated()
        return Principal('user',ORG,frozenset({'files:create'}))
class Payload(StrictModel):
    count:int
@pytest.fixture
def client():
    app=flask.Flask(__name__);init_security(app,Verifier(),max_body_bytes=1024)
    @app.post('/files')
    @require_auth('files:create')
    @validate_body(Payload,limits=Limits(max_bytes=32))
    def create(payload):return {'count':payload.count,'tenant':g.security.tenant_id}
    return app.test_client()
def test_route(client):
    r=client.post('/files',json={'count':1},headers={'Authorization':'Bearer test'})
    assert r.status_code==200 and r.json['tenant']==ORG and r.headers['Cache-Control']=='no-store'
    assert client.post('/files',json={'count':1}).status_code==401
    assert client.post('/files',json={'count':'1'},headers={'Authorization':'Bearer test'}).status_code==400
    assert client.post('/files',data='x',headers={'Authorization':'Bearer test'}).status_code==415
    assert client.post('/files',data=' '*33,content_type='application/json',headers={'Authorization':'Bearer test'}).status_code==413
