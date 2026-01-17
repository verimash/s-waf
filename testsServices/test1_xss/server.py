# start to: uvicorn test_ws_server:app --host 0.0.0.0 --port 4444
import asyncio
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Form
from fastapi.responses import HTMLResponse, JSONResponse

app = FastAPI()

connected_clients = set()
clients_lock = asyncio.Lock()

HTML = """<!doctype html>
<html>
<head>
  <meta charset="utf-8"/>
  <title>WebSocket test - execute scripts</title>
  <style>
    body { font-family: Arial, Helvetica, sans-serif; margin: 20px; }
    #messages { border: 1px solid #ccc; padding: 10px; height: 320px; overflow: auto; background: #f9f9f9; }
    .msg { margin: 6px 0; padding: 6px; border-radius: 6px; background: #fff; box-shadow: 0 0 2px rgba(0,0,0,0.06); }
    #controls { margin-top: 10px; }
  </style>
</head>
<body>
  <h2>WebSocket тест (скрипты выполняются)</h2>
  <p>Подключение к эндпоинту <code>/messages</code>. Сообщения отображаются ниже и <strong>выполняются</strong> (если содержат &lt;script&gt;).</p>

  <div id="messages"></div>

  <div id="controls">
    <textarea id="payload" rows="3" cols="60" placeholder="Текст/HTML, который отправить в WebSocket"></textarea><br/>
    <button id="sendBtn">Отправить через WebSocket</button>
    <button id="clearBtn">Очистить сообщения</button>
  </div>

  <hr/>
  <h4>Server-side send (for testing)</h4>
  <p>Можно POST /send payload=<em>текст</em> чтобы сервер разослал сообщение всем клиентам.</p>

<script>
(function(){
  const messages = document.getElementById('messages');
  const payload = document.getElementById('payload');
  const sendBtn = document.getElementById('sendBtn');
  const clearBtn = document.getElementById('clearBtn');

  function appendAndExecute(html) {
    const wrapper = document.createElement('div');
    wrapper.className = 'msg';

    const tmp = document.createElement('div');
    tmp.innerHTML = html;

    const scripts = Array.from(tmp.querySelectorAll('script'));

    scripts.forEach(s => s.parentNode && s.parentNode.removeChild(s));

    while (tmp.firstChild) {
      wrapper.appendChild(tmp.firstChild);
    }
    messages.appendChild(wrapper);
    messages.scrollTop = messages.scrollHeight;

    (async function runScriptsSequentially() {
      for (const s of scripts) {
        const newScript = document.createElement('script');
        if (s.type) newScript.type = s.type;

        if (s.src) {
          await new Promise((resolve) => {
            newScript.onload = () => resolve();
            newScript.onerror = () => resolve(); // при ошибке всё равно продолжаем
            newScript.src = s.src;
            document.body.appendChild(newScript);
          });
        } else {
          // inline скрипт: переносим текст и добавляем — выполняется сразу
          try {
            newScript.text = s.innerHTML;
            document.body.appendChild(newScript);
          } catch (e) {
            // на случай CSP или других проблем — игнорируем
            console.error('Failed to execute inline script:', e);
          }
        }
      }
    })();
  }

  // Строим URL WebSocket с учётом протокола
  const wsProto = (location.protocol === 'https:') ? 'wss://' : 'ws://';
  const wsUrl = wsProto + location.host + '/messages';
  const ws = new WebSocket(wsUrl);

  ws.onopen = () => {
    appendAndExecute('<em>WebSocket connected.</em>');
  };

  ws.onmessage = (ev) => {
    appendAndExecute(ev.data);
  };

  ws.onclose = () => {
    appendAndExecute('<em>WebSocket disconnected.</em>');
  };

  ws.onerror = (e) => {
    console.error('WebSocket error', e);
    appendAndExecute('<em>WebSocket error (see console).</em>');
  };

  sendBtn.addEventListener('click', () => {
    const val = payload.value || '';
    try {
      ws.send(val);
    } catch (err) {
      appendAndExecute('<em>Failed to send: ' + String(err) + '</em>');
    }
  });

  clearBtn.addEventListener('click', () => {
    messages.innerHTML = '';
  });

})();
</script>
</body>
</html>
"""

@app.get("/", response_class=HTMLResponse)
async def index():
    return HTML

@app.websocket("/messages")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    async with clients_lock:
        connected_clients.add(ws)
    try:
        while True:
            data = await ws.receive_text()
            await broadcast(data)
    except WebSocketDisconnect:
        async with clients_lock:
            connected_clients.discard(ws)
    except Exception:
        async with clients_lock:
            connected_clients.discard(ws)

async def broadcast(message: str):
    async with clients_lock:
        to_remove = []
        for client in list(connected_clients):
            try:
                await client.send_text(message)
            except Exception:
                to_remove.append(client)
        for c in to_remove:
            connected_clients.discard(c)

@app.post("/send")
async def send_message(payload: str = Form(...)):
    await broadcast(payload)
    return JSONResponse({"status":"ok", "sent": payload})
