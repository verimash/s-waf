import re
from urllib.parse import unquote

def general(data):
    # Получаем полезную нагрузку (bytes)
    # Нас интересует в основном направление client->backend (инъекция),
    # но можно проверять и ответы (backend->client) для защиты от Reflected XSS.
    
    payload_bytes = data['packetAnalyzeActual']['stream']
    direction = data['packetAnalyzeActual']['type']
    
    if not payload_bytes: return {"status": True}

    if direction == "client->backend": # Обработка только входящих от клиента frame'ов

        # Попытка декодировать байты в строку
        try:
            # errors='ignore' - чтобы не падать на бинарных данных (картинки и т.д.)
            payload_str = payload_bytes.decode('utf-8', errors='ignore')
        except Exception:return {"status": True}

        decoded_payload = unquote(unquote(payload_str)) # URL Decode (до 2 раз для защиты от double encoding)
        lower_payload = decoded_payload.lower() # 2. Приведение к нижнему регистру для поиска
        normalized = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', '', lower_payload) # Удаление null-байтов и управляющих символов (частый трюк обхода), удаляем всё, что мешает парсеру, но не браузеру
        normalized = re.sub(r'\s+', ' ', normalized) # Удаляем множественные пробелы внутри тегов (упрощение для regex)
        
        xss_patterns = [
            r"<\s*(script|iframe|object|embed|svg|applet|meta|link|style|base|body|html)\b",
            r"<\/\s*(script|iframe|style)\s*>", r"\bon[a-z]+\s*=", r"(java|vb|live)script\s*:",
            r"(alert|prompt|confirm|eval)\s*\(", r"document\.(cookie|domain|location)",
            r"data:text\/html", r"base64\s*,", r"expression\s*\(", r"\.js\b",
        ]

        for pattern in xss_patterns:
            match = re.search(pattern, normalized)
            if match:
                detected_str = match.group(0) # Логируем то, что нашли, для отладки
                
                # Если нашли .js, проверяем контекст, чтобы не блокировать обычные запросы файлов
                # Например GET /script.js HTTP/1.1 - это норм, а <script src=...js> - это плохо
                if pattern == r"\.js\b":
                    if "GET " in payload_str and " HTTP/" in payload_str: continue
                
                print(f"[RULE XSS MATCH] Connection: {data['connectionId']} | Pattern: {pattern} | Found: {detected_str}")
                
                return {
                    "status": False, # БЛОКИРОВАТЬ
                    "message": f"XSS Detected: {detected_str}",
                    "infoDetected": {
                        "type": "XSS",
                        "pattern": pattern,
                        "payload_snippet": detected_str
                    }
                }

    # Если ничего не найдено - пропускаем
    return {"status": True}