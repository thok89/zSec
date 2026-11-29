import io
import pytest
from zsec import *
from zsec.files import safe_filename, copy_bounded, validate_upload_prefix

ORG='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
OTHER='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
class Payload(StrictModel):
    formula: str
    count: int

@pytest.mark.parametrize('raw',[b'{"x":1,"x":2}',b'{"x":NaN}',b'{"x":1e500}',b'"\\uD800"',b'"\\u0000"',b'\xff',b'{',b'\xef\xbb\xbf{}'])
def test_bad_json(raw):
    with pytest.raises(InvalidInput):parse_json(raw)

def test_preserves_engineering_content():
    raw='{"formula":"=SUM(A1:A3)*2+β","count":1}'.encode()
    assert validate(Payload,parse_json(raw)).formula=='=SUM(A1:A3)*2+β'
    for p in [{'formula':'x','count':'1'},{'formula':'x','count':True},{'formula':'x','count':1,'other':1}]:
        with pytest.raises(InvalidInput):validate(Payload,p)

@pytest.mark.parametrize('raw,limits',[(b'{}',Limits(max_bytes=1)),(b'[[[1]]]',Limits(max_depth=2)),(b'[1,2,3]',Limits(max_nodes=3)),(b'"abcd"',Limits(max_string=3))])
def test_limits(raw,limits):
    with pytest.raises(TooLarge):parse_json(raw,limits)

def test_websocket_decoded_values():
    for obj in [{1:'bad'}, {'x':float('inf')}, {'x':b'abc'}]:
        with pytest.raises(InvalidInput):check_json_tree(obj)
    obj=[];obj.append(obj)
    with pytest.raises(TooLarge):check_json_tree(obj)

def test_sanitize_and_redact():
    assert display_name(' e\u0301 ')=='é'
    assert escape_html_text('<script>')=='&lt;script&gt;'
    assert redact({'Authorization':'secret','nested':{'password':'x','data':'ok'}})=={'Authorization':'[REDACTED]','nested':{'password':'[REDACTED]','data':'ok'}}
    assert redact('Bearer abc')=='[REDACTED]'
    with pytest.raises(InvalidInput):display_name('a\u202eb')

def test_rich_html():
    pytest.importorskip('nh3')
    value=sanitize_rich_html('<p onclick="x">Hi<a href="javascript:alert(1)">link</a><script>x</script></p>')
    assert 'onclick' not in value and 'javascript:' not in value and '<script' not in value

def test_tenant_and_resource():
    principal=Principal('user',ORG,frozenset({'files:read'}))
    assert require_resource(principal,resource_tenant=ORG,allowed=True)==ORG
    for org,allowed in [(OTHER,True),(ORG,False),(ORG,1)]:
        with pytest.raises(Forbidden):require_resource(principal,resource_tenant=org,allowed=allowed)
    assert object_key(principal,ORG,ORG,OTHER)==f'{ORG}/{ORG}/{OTHER}'
    class DB:
        def execute(self,q,p):self.query=q;self.params=p
    db=DB();set_local_tenant(db,principal,ORG)
    assert db.params==(ORG,) and '%s' in db.query

@pytest.mark.parametrize('value',['../secret','C:\\temp','CON.txt','a/b','x\x00','..','foo.','\\server'])
def test_file_names(value):
    with pytest.raises(InvalidInput):safe_filename(value)

def test_file_preflight():
    assert safe_filename('P&ID #1.dwg')=='P&ID #1.dwg'
    validate_upload_prefix(b'%PDF-1.7',media_type='application/pdf',allowed=frozenset({'application/pdf'}))
    with pytest.raises(UnsupportedMedia):validate_upload_prefix(b'not pdf',media_type='application/pdf',allowed=frozenset({'application/pdf'}))
    dest=io.BytesIO();assert copy_bounded(io.BytesIO(b'abc'),dest,max_bytes=3)==3
    with pytest.raises(TooLarge):copy_bounded(io.BytesIO(b'abcd'),io.BytesIO(),max_bytes=3)

class Counter:
    def __init__(self):self.n=0
    def eval(self,*args):self.n+=1;return self.n

def test_rate_limit():
    limiter=RedisRateLimiter(Counter(),'zcloud')
    kw=dict(tenant_id=ORG,subject='user',action='upload',limit=1,seconds=60)
    limiter.require(**kw)
    with pytest.raises(RateLimited):limiter.require(**kw)
    class Down:
        def eval(self,*args):raise OSError()
    with pytest.raises(Unavailable):RedisRateLimiter(Down(),'x').require(**kw)
