from fastapi import FastAPI, HTTPException, Security, Depends, Query
from fastapi.security.api_key import APIKeyHeader
import uvicorn
from typing import Optional
from engine.database import DBLogger

API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=True)

class APIService:
    def __init__(self, config, db: DBLogger):
        self.config = config
        self.db = db
        self.app = FastAPI(title="WAF Sidecar API")
        self.setup_routes()

    async def get_api_key(self, api_key_header: str = Security(API_KEY_HEADER)):
        if api_key_header in self.config['api']['keys']:
            return api_key_header
        raise HTTPException(status_code=403, detail="Invalid Key")

    def setup_routes(self):
        @self.app.get("/api/logs")
        async def get_logs(
            limit: int = Query(100, le=10000),
            offset: int = 0, 
            connection_id: Optional[str] = None,
            session_id: Optional[str] = None,
            api_key: str = Depends(self.get_api_key)
        ):
            packets = await self.db.get_packets(limit, offset, connection_id, session_id)
            return {
                "count": len(packets),
                "limit": limit,
                "offset": offset,
                "data": packets
            }

    async def start(self):
        config = uvicorn.Config(self.app, host="0.0.0.0", port=self.config['api']['port'], log_level="error")
        server = uvicorn.Server(config)
        await server.serve()