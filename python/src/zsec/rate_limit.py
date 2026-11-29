import hashlib
import json
import re
from .errors import RateLimited, Unavailable

# Atomic fixed-window counter. First request sets expiry; rejects do not extend it.
_SCRIPT = '''local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return n'''
class RedisRateLimiter:
    def __init__(self, redis, namespace: str):
        if not re.fullmatch(r'[a-zA-Z0-9_.-]{1,64}',namespace):
            raise ValueError('invalid namespace')
        self.redis=redis
        self.namespace=namespace
    def require(self, *, tenant_id: str, subject: str, action: str, limit: int, seconds: int):
        if type(limit) is not int or type(seconds) is not int or limit<1 or not 1<=seconds<=86400:
            raise ValueError('invalid rate limit')
        key=hashlib.sha256(json.dumps([tenant_id,subject,action,seconds],separators=(',',':')).encode()).hexdigest()
        try:
            count=int(self.redis.eval(_SCRIPT,1,f'zsec:{self.namespace}:{key}',seconds))
        except Exception:
            raise Unavailable() from None
        if count>limit:
            raise RateLimited()
