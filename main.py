import asyncio
import uvloop
import json
import os
from engine.rules import RuleEngine
from engine.database import DBLogger
from proxy.server import WAFServer
from api.service import APIService
from proxy.utils import init_jwt_keys

async def main():
    if not os.path.exists("config.json"):
        print("Error: config.json not found")
        return

    with open("config.json", "r") as f:
        config = json.load(f)

    if "jwt" in config: # Инициализация ключей JWT
        init_jwt_keys(config["jwt"].get("cookies_key"), config["jwt"].get("web_session_key"))
        print("[Init] JWT Keys loaded")
    else: print("[Warning] JWT keys not found in config!")

    db = DBLogger(config["database_path"]) # Инициализация БД
    await db.init_db()

    engine = RuleEngine() # Инициализация движка правил

    waf_server = WAFServer(config, engine, db)
    api_server = APIService(config, db)

    await asyncio.gather(
        waf_server.start(),
        api_server.start()
    )

if __name__ == "__main__":
    asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
    try: asyncio.run(main())
    except KeyboardInterrupt: print("Stopping WAF...")