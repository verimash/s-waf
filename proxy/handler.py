import asyncio
import time
import uuid
from engine.rules import RuleEngine
from engine.database import DBLogger
from proxy.utils import generate_web_token
from proxy.http_parser import process_client_headers, process_backend_headers
from proxy.websocket import WebSocketDecoder

class ProxyHandler:
    def __init__(self, reader, writer, dst_host, dst_port, rule_engine: RuleEngine, db: DBLogger):
        self.client_reader = reader
        self.client_writer = writer
        self.dst_host = dst_host
        self.dst_port = dst_port
        self.rule_engine = rule_engine
        self.db = db
        
        self.connection_id = str(uuid.uuid4())
        self.session_id = None 
        self.need_set_cookie = False
        self.packet_history = [] 

        self.ws_decoder_client = WebSocketDecoder()
        self.ws_decoder_server = WebSocketDecoder()
        self.is_websocket_active = False

    async def start(self):
        try:
            backend_reader, backend_writer = await asyncio.open_connection(
                self.dst_host, self.dst_port
            )
        except Exception as e:
            print(f"[Proxy] Connection failed to backend - {e}")
            self.client_writer.close()
            return

        task1 = asyncio.create_task(self.client_to_backend(self.client_reader, backend_writer))
        task2 = asyncio.create_task(self.backend_to_client(backend_reader, self.client_writer))

        done, pending = await asyncio.wait([task1, task2], return_when=asyncio.FIRST_COMPLETED)

        for p in pending: p.cancel()
        self.client_writer.close()
        backend_writer.close()

    async def client_to_backend(self, reader, writer):
        buffer_size = 65536
        try:
            while True:
                data = await reader.read(buffer_size)
                if not data: break 

                timestamp = time.time()
                
                payload_to_analyze = data 
                final_data_to_send = data

                if not self.is_websocket_active:
                    modified_data, detected_token = process_client_headers(data)
                    
                    if detected_token:
                        self.session_id = detected_token
                    elif self.session_id is None:
                        if any(data.startswith(m) for m in [b'GET', b'POST', b'PUT', b'DELETE', b'HEAD', b'OPTIONS', b'PATCH']):
                            self.session_id = generate_web_token()
                            self.need_set_cookie = True

                    if b"Upgrade: websocket" in modified_data.lower() or b"upgrade: websocket" in data.lower(): self.is_websocket_active = True
                    
                    final_data_to_send = modified_data
                    payload_to_analyze = modified_data
                else:
                    decoded_msgs = self.ws_decoder_client.process_chunk(data)
                    
                    if decoded_msgs: payload_to_analyze = b"".join(decoded_msgs)
                    else: payload_to_analyze = b""
                    final_data_to_send = data

                # WAF АНАЛИЗ
                allowed = True
                if payload_to_analyze:
                    allowed, _ = self.rule_engine.check_packet("client->backend", payload_to_analyze, self.connection_id, self.packet_history)

                log_entry = {
                    "connection_id": self.connection_id,
                    "session_id": self.session_id,
                    "timestamp": timestamp,
                    "direction": "client->backend",
                    "stream": payload_to_analyze, # В базу пишем ЧИСТЫЕ данные
                    "payload": payload_to_analyze,
                    "analyze": not allowed
                }
                
                if payload_to_analyze:
                    self.packet_history.append(log_entry)
                    if len(self.packet_history) > 50: self.packet_history.pop(0)

                await self.db.log_packet(log_entry)

                if not allowed:
                    print(f"[Block] TCP:{self.connection_id} blocked content")
                    # Для HTTP шлем 403, для WS и подобных просто рвем
                    if not self.is_websocket_active:
                        writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\nWAF Blocked")
                        await writer.drain()
                    break

                writer.write(final_data_to_send)
                await writer.drain()

        except Exception as e: print(f"[C->B Error]: {e}")

    async def backend_to_client(self, reader, writer):
        buffer_size = 65536
        try:
            while True:
                data = await reader.read(buffer_size)
                if not data: break 

                timestamp = time.time()
                payload_to_analyze = data
                final_data_to_send = data

                if not self.is_websocket_active:
                    token_to_set = self.session_id if self.need_set_cookie else None
                    if self.need_set_cookie: self.need_set_cookie = False

                    modified_data = process_backend_headers(data, token_to_set)
                    
                    if b"101 Switching Protocols" in data: self.is_websocket_active = True
                    
                    final_data_to_send = modified_data
                    payload_to_analyze = modified_data
                else:
                    # Режим WebSocket
                    decoded_msgs = self.ws_decoder_server.process_chunk(data)
                    if decoded_msgs: payload_to_analyze = b"".join(decoded_msgs)
                    else: payload_to_analyze = b""
                    
                    final_data_to_send = data

                allowed = True
                if payload_to_analyze:
                    allowed, _ = self.rule_engine.check_packet("backend->client", payload_to_analyze, self.connection_id, self.packet_history)

                log_entry = {
                    "connection_id": self.connection_id,
                    "session_id": self.session_id,
                    "timestamp": timestamp,
                    "direction": "backend->client",
                    "stream": payload_to_analyze,
                    "payload": payload_to_analyze,
                    "analyze": not allowed
                }
                
                if payload_to_analyze:
                    self.packet_history.append(log_entry)
                    if len(self.packet_history) > 50: self.packet_history.pop(0)

                await self.db.log_packet(log_entry)

                if not allowed: break

                writer.write(final_data_to_send)
                await writer.drain()

        except Exception as e:
            print(f"[B->C Error]: {e}")