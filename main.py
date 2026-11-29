import os, re, json, time, secrets, threading, urllib.request
from flask import Flask, request, jsonify, send_from_directory, session
from werkzeug.security import generate_password_hash, check_password_hash
import psycopg
from psycopg.types.json import Jsonb

app = Flask(__name__)
BASE = os.path.dirname(os.path.abspath(__file__))
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
if not os.environ.get("SECRET_KEY"):
    print("AVISO: defina SECRET_KEY no Railway, senão os logins caem a cada reinício.", flush=True)
app.config.update(
    MAX_CONTENT_LENGTH=2_000_000,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=bool(os.environ.get("RAILWAY_ENVIRONMENT")),
    PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 30,
)
KEY = os.environ.get("RESEND_API_KEY", "")
DESTINO = os.environ.get("FEEDBACK_TO", "")
DB = os.environ.get("DATABASE_URL", "")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
acessos = {}


def db():
    return psycopg.connect(DB, connect_timeout=5)


def iniciar_banco():
    if not DB:
        print("AVISO: DATABASE_URL não definida. Login e dados na nuvem desativados.", flush=True)
        return
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS usuarios(
            id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL,
            senha_hash TEXT NOT NULL, criado TIMESTAMPTZ DEFAULT now())""")
        c.execute("""CREATE TABLE IF NOT EXISTS dados(
            usuario_id INT PRIMARY KEY REFERENCES usuarios(id) ON DELETE CASCADE,
            conteudo JSONB NOT NULL, atualizado TIMESTAMPTZ DEFAULT now())""")


try:
    iniciar_banco()
except Exception as e:
    print("Falha ao preparar o banco:", e, flush=True)


def ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0].strip()


def limite(chave, maximo):
    agora = time.time()
    r = [t for t in acessos.get(chave, []) if agora - t < 3600]
    if len(r) >= maximo:
        return False
    acessos[chave] = r + [agora]
    return True


@app.after_request
def cabecalhos(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    return r


@app.get("/")
def home():
    r = send_from_directory(BASE, "index.html")
    r.headers["Cache-Control"] = "no-cache"
    return r


@app.get("/health")
def health():
    return "ok"


def credenciais():
    d = request.get_json(silent=True) or {}
    return str(d.get("email", "")).strip().lower()[:200], str(d.get("senha", ""))[:200]


@app.post("/api/cadastro")
def cadastro():
    if not DB:
        return jsonify(erro="Banco de dados não configurado."), 503
    if not limite("cad:" + ip(), 10):
        return jsonify(erro="Muitas tentativas. Tente mais tarde."), 429
    email, senha = credenciais()
    if not EMAIL_RE.match(email):
        return jsonify(erro="E-mail inválido."), 400
    if len(senha) < 8:
        return jsonify(erro="A senha precisa ter pelo menos 8 caracteres."), 400
    try:
        with db() as c:
            uid = c.execute(
                "INSERT INTO usuarios(email, senha_hash) VALUES(%s, %s) RETURNING id",
                (email, generate_password_hash(senha)),
            ).fetchone()[0]
    except psycopg.errors.UniqueViolation:
        return jsonify(erro="Este e-mail já tem conta. Use Entrar."), 409
    session.clear()
    session.permanent = True
    session["uid"] = uid
    return jsonify(ok=True)


@app.post("/api/login")
def login():
    if not DB:
        return jsonify(erro="Banco de dados não configurado."), 503
    if not limite("log:" + ip(), 20):
        return jsonify(erro="Muitas tentativas. Tente mais tarde."), 429
    email, senha = credenciais()
    with db() as c:
        row = c.execute("SELECT id, senha_hash FROM usuarios WHERE email=%s", (email,)).fetchone()
    if not row or not check_password_hash(row[1], senha):
        return jsonify(erro="E-mail ou senha incorretos."), 401
    session.clear()
    session.permanent = True
    session["uid"] = row[0]
    return jsonify(ok=True)


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@app.get("/api/eu")
def eu():
    uid = session.get("uid")
    if not uid or not DB:
        return jsonify(erro="Não autenticado."), 401
    with db() as c:
        u = c.execute("SELECT email FROM usuarios WHERE id=%s", (uid,)).fetchone()
        if not u:
            session.clear()
            return jsonify(erro="Não autenticado."), 401
        d = c.execute("SELECT conteudo FROM dados WHERE usuario_id=%s", (uid,)).fetchone()
    return jsonify(email=u[0], dados=d[0] if d else None)


@app.put("/api/dados")
def salvar():
    uid = session.get("uid")
    if not uid or not DB:
        return jsonify(erro="Não autenticado."), 401
    d = request.get_json(silent=True)
    if not isinstance(d, dict) or not isinstance(d.get("os"), list) or not isinstance(d.get("empresa"), dict):
        return jsonify(erro="Dados inválidos."), 400
    with db() as c:
        c.execute(
            """INSERT INTO dados(usuario_id, conteudo, atualizado) VALUES(%s, %s, now())
               ON CONFLICT(usuario_id) DO UPDATE SET conteudo=EXCLUDED.conteudo, atualizado=now()""",
            (uid, Jsonb(d)),
        )
    return jsonify(ok=True)


def enviar_email(texto, contato):
    if not (KEY and DESTINO):
        print("E-mail não configurado (faltam RESEND_API_KEY e FEEDBACK_TO).", flush=True)
        return
    corpo = {
        "from": "Bancada <onboarding@resend.dev>",
        "to": [DESTINO],
        "subject": "Nova sugestão no Bancada",
        "text": f"{texto}\n\nContato: {contato or 'não informado'}",
    }
    req = urllib.request.Request(
        "https://api.resend.com/emails",
        data=json.dumps(corpo).encode(),
        headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json", "User-Agent": "bancada/1.0"},
    )
    try:
        urllib.request.urlopen(req, timeout=10)
    except Exception as e:
        print("Falha ao enviar e-mail:", e, flush=True)


@app.post("/api/feedback")
def feedback():
    d = request.get_json(silent=True) or {}
    if d.get("site"):
        return jsonify(ok=True)
    texto = str(d.get("mensagem", "")).strip()[:2000]
    contato = str(d.get("contato", "")).strip()[:200]
    if len(texto) < 3:
        return jsonify(ok=False, erro="Escreva sua mensagem."), 400
    if not limite("fb:" + ip(), 5):
        return jsonify(ok=False, erro="Muitas mensagens seguidas. Tente mais tarde."), 429
    print("FEEDBACK:", json.dumps({"mensagem": texto, "contato": contato}, ensure_ascii=False), flush=True)
    threading.Thread(target=enviar_email, args=(texto, contato), daemon=True).start()
    return jsonify(ok=True)


if __name__ == "__main__":
    from waitress import serve
    serve(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8080)))
