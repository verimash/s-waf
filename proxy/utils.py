import jwt
import time
import uuid

COOKIES_JWT_KEY = None
WEB_SESSION_KEY = None

def init_jwt_keys(cookies_key, session_key):
    global COOKIES_JWT_KEY, WEB_SESSION_KEY
    COOKIES_JWT_KEY = cookies_key
    WEB_SESSION_KEY = session_key

def generate_web_token():
    return str(uuid.uuid4())

def encode_cookie_value(value):
    if not COOKIES_JWT_KEY: return value
    try:
        return jwt.encode({
            "undefined": value,
            "whois": "https://t.me/verimash/281",
            "iat": int(time.time())
        }, COOKIES_JWT_KEY, algorithm="HS256")
    except Exception as e:
        print(f"[JWT Encode Error] {e}")
        return value

def encode_web_token(token_value):
    if not WEB_SESSION_KEY: return token_value
    try:
        return jwt.encode({
            "undefined": token_value,
            "type": "https://t.me/verimash/281",
            "iat": int(time.time())
        }, WEB_SESSION_KEY, algorithm="HS256")
    except Exception: return token_value

def decode_cookie_value(token):
    if not COOKIES_JWT_KEY: return token
    try:
        decoded = jwt.decode(token, COOKIES_JWT_KEY, algorithms=["HS256"])
        return decoded.get('undefined')
    except Exception: return None

def decode_web_token(token):
    if not WEB_SESSION_KEY: return token
    try:
        decoded = jwt.decode(token, WEB_SESSION_KEY, algorithms=["HS256"])
        return decoded.get('undefined')
    except Exception: return None