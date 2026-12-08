from functools import wraps
from uuid import uuid4
from .auth import TokenVerifier
from .errors import SecurityError, UnsupportedMedia, InvalidInput
from .validation import Limits, parse_json, validate

def init_security(app, verifier: TokenVerifier | None = None, *, max_body_bytes: int=128*1024, json_limits: Limits | None = None):
    from flask import g, jsonify, request
    from werkzeug.exceptions import RequestEntityTooLarge
    if type(max_body_bytes) is not int or max_body_bytes<1:
        raise ValueError('positive request limit required')
    current = app.config.get('MAX_CONTENT_LENGTH')
    app.config['MAX_CONTENT_LENGTH'] = min(current,max_body_bytes) if current is not None else max_body_bytes
    app.extensions['zsec.verifier'] = verifier
    @app.before_request
    def context():
        # Generate server-owned identifier; external trace headers are not trusted.
        g.correlation_id = str(uuid4())
        if json_limits is not None and request.is_json:
            if request.headers.get('Content-Encoding', 'identity').lower() != 'identity':
                raise UnsupportedMedia()
            current = request.max_content_length
            request.max_content_length = min(current, json_limits.max_bytes) if current is not None else json_limits.max_bytes
            raw = request.get_data(cache=True)
            if raw:
                if not isinstance(parse_json(raw, json_limits), dict):
                    raise InvalidInput()
    @app.errorhandler(SecurityError)
    def security_error(error):
        response = jsonify(error=error.code, correlation_id=g.get('correlation_id'))
        response.status_code = error.status
        if error.status == 401:
            response.headers['WWW-Authenticate'] = 'Bearer'
        return response
    @app.errorhandler(RequestEntityTooLarge)
    def large(_):
        return jsonify(error='payload_too_large',correlation_id=g.get('correlation_id')),413
    @app.after_request
    def headers(response):
        response.headers['X-Content-Type-Options']='nosniff'
        response.headers['Referrer-Policy']='no-referrer'
        response.headers['X-Frame-Options']='DENY'
        response.headers['Cache-Control']='no-store'
        response.headers['X-Correlation-ID']=g.get('correlation_id','')
        return response

def require_auth(*scopes: str, machine: bool=False):
    def decorate(fn):
        @wraps(fn)
        def wrapper(*args,**kwargs):
            from flask import current_app, g, request
            principal = current_app.extensions['zsec.verifier'].from_header(request.headers.get('Authorization',''))
            principal.require(*scopes,machine=machine)
            g.security = principal
            return fn(*args,**kwargs)
        return wrapper
    return decorate

def validate_body(schema, *, limits: Limits=Limits()):
    def decorate(fn):
        @wraps(fn)
        def wrapper(*args,**kwargs):
            from flask import request
            if not request.is_json or request.headers.get('Content-Encoding','identity').lower()!='identity':
                raise UnsupportedMedia()
            # Flask 3.1 enforces this while reading the stream, even for chunked requests
            # when the WSGI server supplies wsgi.input_terminated.
            current = request.max_content_length
            request.max_content_length = min(current,limits.max_bytes) if current is not None else limits.max_bytes
            raw = request.get_data(cache=True)
            payload = validate(schema,parse_json(raw,limits),limits)
            if 'payload' in kwargs:
                raise InvalidInput()
            return fn(*args,payload=payload,**kwargs)
        return wrapper
    return decorate
