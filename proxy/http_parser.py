import re
from proxy.utils import encode_cookie_value, decode_cookie_value, encode_web_token, decode_web_token

TRACKING_COOKIE_NAME = "webUniqueToken" # cookie-name

def process_client_headers(data):
    try:
        header_end_idx = data.find(b"\r\n\r\n")
        if header_end_idx == -1: 
            return data, None

        headers_raw = data[:header_end_idx].decode('utf-8', errors='ignore')
        body_raw = data[header_end_idx:]
        
        new_headers_lines = []
        detected_token = None

        lines = headers_raw.split('\r\n')
        for line in lines:
            line_lower = line.lower()

            if line_lower.startswith("sec-websocket-extensions"): continue

            if line_lower.startswith("cookie:"):
                key_val_part = line[7:].strip()
                if not key_val_part: continue

                cookies = key_val_part.split(';')
                valid_cookies = []

                for cookie in cookies:
                    if '=' not in cookie: continue
                    k, v = cookie.strip().split('=', 1)
                    
                    if k == TRACKING_COOKIE_NAME:
                        real_val = decode_web_token(v)
                        if real_val: detected_token = real_val
                        if real_val: valid_cookies.append(f"{k}={real_val}")
                        continue

                    real_val = decode_cookie_value(v)
                    if real_val is not None: valid_cookies.append(f"{k}={real_val}")

                if valid_cookies: new_headers_lines.append("Cookie: " + "; ".join(valid_cookies))
            else: new_headers_lines.append(line)
        
        new_headers = "\r\n".join(new_headers_lines).encode('utf-8')
        return new_headers + body_raw, detected_token

    except Exception as e:
        print(f"[HTTP Parse Error Client]: {e}")
        return data, None

def process_backend_headers(data, session_token_to_set=None):
    try:
        header_end_idx = data.find(b"\r\n\r\n")
        if header_end_idx == -1:  return data

        headers_raw = data[:header_end_idx].decode('utf-8', errors='ignore')
        body_raw = data[header_end_idx:]
        
        new_headers_lines = []
        lines = headers_raw.split('\r\n')
        
        for line in lines:
            if line.lower().startswith("set-cookie:"):
                parts = line[11:].strip().split(';')
                first_part = parts[0]
                
                if '=' in first_part:
                    k, v = first_part.split('=', 1)
                    jwt_val = encode_cookie_value(v)
                    parts[0] = f"{k}={jwt_val}"
                    new_line = "Set-Cookie: " + ";".join(parts)
                    new_headers_lines.append(new_line)
                else: new_headers_lines.append(line)
            else: new_headers_lines.append(line)

        if session_token_to_set:
            encoded_token = encode_web_token(session_token_to_set)
            cookie_line = f"Set-Cookie: {TRACKING_COOKIE_NAME}={encoded_token}; Path=/; HttpOnly; SameSite=Lax"
            new_headers_lines.insert(1, cookie_line)

        new_headers = "\r\n".join(new_headers_lines).encode('utf-8')
        return new_headers + body_raw

    except Exception as e:
        print(f"[HTTP Parse Error Backend]: {e}")
        return data