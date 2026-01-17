import re
from urllib.parse import unquote
import base64

def general(data):
    # Получаем полезную нагрузку (bytes)
    # Нас интересует в основном направление client->backend (инъекция),
    # но можно проверять и ответы (backend->client) для защиты от Reflected XSS.
    
    payload_bytes = data['packetAnalyzeActual']['stream']
    direction = data['packetAnalyzeActual']['type']
    
    if not payload_bytes: return {"status": True}

    print("Payload request", payload_bytes)

    # if direction == "client->backend": # Обработка только входящих от клиента frame'ов
    if (direction == "client->backend") and "GET /api/test HTTP/1.1" in payload_bytes.decode():
            
        loginFlag = False
        for packet in data['packets']:
            streamData = base64.b64decode(packet['stream']).decode()
            if ("HTTP/1.1 303 See Other" in streamData) and ("location: /dashboard" in streamData) and ("Set-Cookie: session=" in streamData):
                loginFlag = True # обнаружение пакета входа
                break

        if not loginFlag: return {"status": False, "message": "Account is not a login, token grabbed"}

    # Если ничего не найдено - пропускаем
    return {"status": True}