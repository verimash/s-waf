import os
import glob
import time
import base64
import traceback

class RuleEngine:
    def __init__(self, functions_dir="functions"):
        self.functions_dir = functions_dir
        self.rules = []
        self.reload_rules()

    def reload_rules(self):
        self.rules = []
        files = glob.glob(os.path.join(self.functions_dir, "*.py"))
        for f in files:
            with open(f, 'r', encoding='utf-8') as file:
                code_str = file.read()
                try:
                    # Компилируем код
                    compiled = compile(code_str, f, 'exec')
                    self.rules.append({"filename": f, "code": compiled})
                    print(f"[Rules] Loaded: {f}")
                except Exception as e: print(f"[Rules] Error compiling {f}: {e}")

    def check_packet(self, direction, payload: bytes, connection_id, history_packets):
        packets_json = []
        for pkt in history_packets:
            packets_json.append({
                "type": pkt['direction'],
                "stream": base64.b64encode(pkt['payload']).decode('utf-8'),
                "timestamp": pkt['timestamp'],
                "analyze": True
            })

        context_data = {
            "connectionId": connection_id,
            "webUniqueToken": "N/A", # Упрощение для TCP
            "webUniqueSessions": [],
            "packets": packets_json,
            "packetAnalyzeActual": {
                "type": direction,
                "stream": payload  # Передаем байты, скрипт может захотеть их читать как bytes
            }
        }

        # Прогоняем через все правила
        for rule in self.rules:
            ns = {}
            try:
                exec(rule['code'], ns)
                if 'general' in ns:
                    # Вызываем функцию general(data)
                    result = ns['general'](context_data)
                    
                    # Если функция вернула dict со статусом False -> БЛОКИРУЕМ
                    if isinstance(result, dict):
                        if result.get("status") is False:
                            print(f"[WAF] BLOCKED by {rule['filename']}")
                            return False, payload 

            except Exception as e:
                print(f"[RuleExec Error] {rule['filename']}: {e}")
                traceback.print_exc()

        return True, payload
