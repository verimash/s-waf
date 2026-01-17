import aiosqlite
import asyncio
import base64

class DBLogger:
    def __init__(self, db_path):
        self.db_path = db_path
        self.queue = asyncio.Queue()

    async def init_db(self):
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute("""
                CREATE TABLE IF NOT EXISTS packets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    connection_id TEXT,
                    session_id TEXT,
                    timestamp REAL,
                    direction TEXT,
                    payload TEXT,
                    verdict TEXT
                );
            """)

            await db.execute("CREATE INDEX IF NOT EXISTS idx_conn ON packets(connection_id);")
            await db.execute("CREATE INDEX IF NOT EXISTS idx_sess ON packets(session_id);")
            await db.commit()
        asyncio.create_task(self._worker())

    async def log_packet(self, data):
        await self.queue.put(data)

    async def get_packets(self, limit=10000, offset=0, connection_id=None, session_id=None):
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            
            query = "SELECT * FROM packets WHERE 1=1"
            params = []
            
            if connection_id:
                query += " AND connection_id = ?"
                params.append(connection_id)
            
            if session_id:
                query += " AND session_id = ?"
                params.append(session_id)
            
            query += " ORDER BY id DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])
            
            cursor = await db.execute(query, tuple(params))
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]

    async def _worker(self):
        while True:
            data = await self.queue.get()
            try:
                raw_payload = data['payload']
                b64_payload = base64.b64encode(raw_payload).decode('utf-8')

                async with aiosqlite.connect(self.db_path) as db:
                    await db.execute(
                        """
                        INSERT INTO packets 
                        (connection_id, session_id, timestamp, direction, payload, verdict) 
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            data['connection_id'],
                            data.get('session_id'),
                            data['timestamp'], 
                            data['direction'], 
                            b64_payload,
                            str(data['analyze'])
                        )
                    )
                    await db.commit()
            except Exception as e:
                print(f"[DB Error] {e}")
            finally:
                self.queue.task_done()