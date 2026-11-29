import json
import httpx
import pytest
from zsec import *
ORG='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
P=Principal('auth0|u',ORG,frozenset())
POLICY={'version':0,'settings':{'require_mfa':True,'external_sharing_enabled':False,'session_idle_minutes':30,'access_review_interval_days':90,'audit_retention_days':365},'changed_by':None,'created_at':None}

def test_audit_contract():
    event=new_event(P,ORG,action='file.created',resource_type='file',metadata={'count':1})
    calls=[]
    def handler(request):
        assert request.url.path=='/api/v1/events'
        assert request.headers['authorization']=='Bearer machine-token'
        body=json.loads(request.content);calls.append(body)
        assert body['metadata']=={'count':1} and body['company_id']==ORG and 'service' not in body
        return httpx.Response(201,json={'event_id':body['event_id'],'sequence_id':'1','duplicate':False})
    c=AuditClient('https://audit.example',lambda:'machine-token',transport=httpx.MockTransport(handler))
    try:c.deliver(event);c.deliver(event);assert calls[0]==calls[1]
    finally:c.close()
    with pytest.raises(InvalidInput):new_event(P,ORG,action='file.created',resource_type='file',metadata={'password':'secret'})

def test_policy_contract():
    def handler(request):
        assert request.url.path==f'/api/v1/internal/companies/{ORG}/policy'
        return httpx.Response(200,json=POLICY)
    c=PolicyClient('https://admin.example',lambda:'machine-token',transport=httpx.MockTransport(handler))
    try:
        assert c.fetch(P,ORG).settings.require_mfa
        with pytest.raises(Forbidden):c.fetch(P,'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb')
    finally:c.close()

def test_no_redirect_and_no_unsafe_origin():
    with pytest.raises(ValueError):PolicyClient('http://admin.example',lambda:'x')
    with pytest.raises(ValueError):PolicyClient('https://admin.example@evil.example',lambda:'x')
    c=PolicyClient('https://admin.example',lambda:'x',transport=httpx.MockTransport(lambda r:httpx.Response(302,headers={'Location':'https://evil.example'})))
    try:
        with pytest.raises(Unavailable):c.fetch(P,ORG)
    finally:c.close()
