# start to: uvicorn test_ws_server:app --host 0.0.0.0 --port 4444
from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware
from typing import Optional

app = FastAPI()

# В реальном приложении поменяйте секрет на надёжный
app.add_middleware(SessionMiddleware, secret_key="change-me-to-a-random-secret")

USERNAME = "test"
PASSWORD = "test1234"

# Используем уникальные маркеры вместо {…}, чтобы не ломать CSS/JS с фигурными скобками.
LOGIN_HTML = """<!doctype html>
<html>
<head>
  <meta charset="utf-8"/>
  <title>Login</title>
  <style>
    body { font-family: Arial, Helvetica, sans-serif; display:flex; align-items:center; justify-content:center; height:100vh; margin:0; background:#f2f4f7; }
    .box { background: white; padding:24px; border-radius:8px; box-shadow:0 6px 18px rgba(0,0,0,0.06); width:320px; }
    input[type=text], input[type=password] { width:100%; padding:8px; margin:8px 0; box-sizing:border-box; }
    button { padding:8px 12px; cursor:pointer; }
    .error { color: #b00020; margin-bottom:8px; }
    .note { font-size:12px; color:#666; margin-top:10px; }
  </style>
</head>
<body>
  <div class="box">
    <h2>Вход</h2>
    __ERROR_BLOCK__
    <form method="post" action="/login">
      <label>Username</label><br/>
      <input type="text" name="username" required autofocus value="__USERNAME_VAL__"/><br/>
      <label>Password</label><br/>
      <input type="password" name="password" required /><br/>
      <div style="margin-top:10px;">
        <button type="submit">Login</button>
      </div>
    </form>
    <div class="note">Для теста используйте: <strong>test</strong> / <strong>test1234</strong></div>
  </div>
</body>
</html>
"""

DASHBOARD_HTML = """<!doctype html>
<html>
<head>
  <meta charset="utf-8"/>
  <title>Dashboard</title>
  <style>
    body { font-family: Arial, Helvetica, sans-serif; margin:24px; background:#f7fafc; }
    .card { background:white; padding:20px; border-radius:8px; box-shadow: 0 4px 12px rgba(0,0,0,0.06); max-width:800px; }
    button { padding:8px 12px; cursor:pointer; }
    pre { background:#0f1724; color:#e6eef8; padding:12px; border-radius:6px; white-space:pre-wrap; word-wrap:break-word; }
    .top { display:flex; justify-content:space-between; align-items:center; margin-bottom:12px; }
    .logout { font-size:14px; }
  </style>
</head>
<body>
  <div class="card">
    <div class="top">
      <div>
        <h2>Добро пожаловать, __USER__!</h2>
        <div>Это тестовая страница после входа.</div>
      </div>
      <div class="logout">
        <form method="post" action="/logout" style="display:inline;">
          <button type="submit">Logout</button>
        </form>
      </div>
    </div>

    <hr/>

    <h3>API тест</h3>
    <p>Нажмите кнопку, чтобы выполнить запрос <code>/api/test</code> — ответ появится ниже.</p>
    <div>
      <button id="testBtn">Test API</button>
    </div>
    <div style="margin-top:12px;">
      <strong>Response:</strong>
      <pre id="resp">ничего ещё не выполнено</pre>
    </div>
  </div>

<script>
document.getElementById('testBtn').addEventListener('click', async () => {
  const pre = document.getElementById('resp');
  pre.textContent = 'Loading...';
  try {
    const res = await fetch('/api/test', {
      method: 'GET',
      credentials: 'same-origin' // чтобы отправлять cookie сессии
    });
    const text = await res.text();
    // показываем статус-код и тело
    pre.textContent = 'HTTP ' + res.status + '\\n' + text;
  } catch (e) {
    pre.textContent = 'Fetch error: ' + String(e);
  }
});
</script>
</body>
</html>
"""

@app.get("/")
def root_redirect():
    return RedirectResponse(url="/login")

@app.get("/login")
def login_get(request: Request, error: Optional[str] = None):
    session = request.session
    if session.get("user"):
        return RedirectResponse(url="/dashboard")
    error_block = f'<div class="error">{error}</div>' if error else ""
    content = LOGIN_HTML.replace("__ERROR_BLOCK__", error_block).replace("__USERNAME_VAL__", "")
    return HTMLResponse(content)

@app.post("/login")
async def login_post(request: Request, username: str = Form(...), password: str = Form(...)):
    if username == USERNAME and password == PASSWORD:
        request.session['user'] = username
        return RedirectResponse(url="/dashboard", status_code=303)
    error_msg = "Неверный логин или пароль"
    content = LOGIN_HTML.replace("__ERROR_BLOCK__", f'<div class="error">{error_msg}</div>').replace("__USERNAME_VAL__", username)
    return HTMLResponse(content, status_code=401)

@app.post("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/login", status_code=303)

@app.get("/dashboard")
def dashboard(request: Request):
    session = request.session
    user = session.get("user")
    if not user:
        return RedirectResponse(url="/login")
    content = DASHBOARD_HTML.replace("__USER__", user)
    return HTMLResponse(content)

@app.get("/api/test")
def api_test(request: Request):
    session = request.session
    if not session.get("user"):
        return JSONResponse({"detail": "Unauthorized"}, status_code=401)
    return JSONResponse({"status": "OK", "message": "PONG! :)"})