import asyncio
from proxy.handler import ProxyHandler

class WAFServer:
    def __init__(self, config, rule_engine, db_logger):
        self.config = config
        self.rule_engine = rule_engine
        self.db = db_logger

    async def handle_connection(self, reader, writer):
        handler = ProxyHandler(
            reader, writer, 
            self.config['service']['dstHost'], 
            self.config['service']['dstPort'],
            self.rule_engine,
            self.db
        )
        await handler.start()

    async def start(self):
        port = self.config['service']['listenPort']
        server = await asyncio.start_server(
            self.handle_connection, 
            '0.0.0.0', 
            port
        )
        print(f"[WAF] Listening on port {port} -> Forwarding to {self.config['service']['dstHost']}:{self.config['service']['dstPort']}")
        async with server: await server.serve_forever()
