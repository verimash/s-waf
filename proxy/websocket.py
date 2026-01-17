import struct

class WebSocketDecoder:
    def __init__(self):
        self.buffer = b""

    def process_chunk(self, chunk):
        self.buffer += chunk
        messages = []
        
        while True:
            if len(self.buffer) < 2:
                break
            
            b1 = self.buffer[0]
            opcode = b1 & 0x0F
            
            b2 = self.buffer[1]
            masked = (b2 & 0x80) >> 7
            payload_len = b2 & 0x7F
            
            offset = 2
            
            if payload_len == 126:
                if len(self.buffer) < 4: break
                payload_len = struct.unpack(">H", self.buffer[2:4])[0]
                offset = 4
            elif payload_len == 127:
                if len(self.buffer) < 10: break
                payload_len = struct.unpack(">Q", self.buffer[2:10])[0]
                offset = 10
            
            # Чтение ключа маски
            masking_key = None
            if masked:
                if len(self.buffer) < offset + 4: break
                masking_key = self.buffer[offset:offset+4]
                offset += 4
            
            total_len = offset + payload_len
            if len(self.buffer) < total_len: break
            
            data = self.buffer[offset:total_len]
            
            final_payload = data
            if masked and masking_key:
                unmasked = bytearray(len(data))
                for i in range(len(data)): unmasked[i] = data[i] ^ masking_key[i % 4]
                final_payload = bytes(unmasked)
            
            # Opcode 1 (Text) или 2 (Binary) - это полезные данные
            # Opcode 8 (Close), 9 (Ping), 10 (Pong) - служебные
            if opcode in [1, 2]:
                messages.append(final_payload)
            
            self.buffer = self.buffer[total_len:]
            
        return messages