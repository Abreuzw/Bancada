import os, re, json, time, secrets, threading, hmac, math, datetime, urllib.request, urllib.error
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
ASAAS_KEY = os.environ.get("ASAAS_API_KEY", "")
ASAAS_URL = "https://api.asaas.com/v3" if os.environ.get("ASAAS_AMBIENTE", "sandbox") == "producao" else "https://api-sandbox.asaas.com/v3"
ASAAS_WEBHOOK_TOKEN = os.environ.get("ASAAS_WEBHOOK_TOKEN", "")
PRECO = float(os.environ.get("PRECO_MENSAL", "39.90"))
DIAS_TESTE = int(os.environ.get("DIAS_TESTE", "7"))
GRACA_DIAS = 3
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")
ADMINS = {e.strip().lower() for e in os.environ.get("ADMIN_EMAILS", "").split(",") if e.strip()}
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
        c.execute("ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS aceite_em TIMESTAMPTZ")
        c.execute("ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS aceite_versao TEXT")
        c.execute("ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS acesso_ate TIMESTAMPTZ")
        c.execute("ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS asaas_cliente TEXT")
        c.execute("ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS asaas_assinatura TEXT")
        c.execute("ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS pago_alguma_vez BOOLEAN DEFAULT FALSE")
        c.execute("""CREATE TABLE IF NOT EXISTS pagamentos(
            id TEXT PRIMARY KEY, usuario_id INT REFERENCES usuarios(id) ON DELETE CASCADE,
            valor NUMERIC, criado TIMESTAMPTZ DEFAULT now())""")
        c.execute("UPDATE usuarios SET acesso_ate = now() + make_interval(days => %s) WHERE acesso_ate IS NULL", (DIAS_TESTE,))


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
    if not (request.get_json(silent=True) or {}).get("aceite"):
        return jsonify(erro="É preciso aceitar os Termos de Uso e a Política de Privacidade."), 400
    try:
        with db() as c:
            uid = c.execute(
                "INSERT INTO usuarios(email, senha_hash, aceite_em, aceite_versao, acesso_ate) VALUES(%s, %s, now(), %s, now() + make_interval(days => %s)) RETURNING id",
                (email, generate_password_hash(senha), VERSAO_TERMOS, DIAS_TESTE),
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
        u = linha_usuario(c, uid)
        if not u:
            session.clear()
            return jsonify(erro="Não autenticado."), 401
        d = c.execute("SELECT conteudo FROM dados WHERE usuario_id=%s", (uid,)).fetchone()
    return jsonify(email=u[0], dados=d[0] if d else None, plano=calcular_plano(u))


@app.put("/api/dados")
def salvar():
    uid = session.get("uid")
    if not uid or not DB:
        return jsonify(erro="Não autenticado."), 401
    d = request.get_json(silent=True)
    if not isinstance(d, dict) or not isinstance(d.get("os"), list) or not isinstance(d.get("empresa"), dict):
        return jsonify(erro="Dados inválidos."), 400
    with db() as c:
        u = linha_usuario(c, uid)
    if not u or not calcular_plano(u)["ativo"]:
        return jsonify(erro="Seu teste terminou. Assine para continuar salvando.", codigo="assinatura"), 402
    with db() as c:
        c.execute(
            """INSERT INTO dados(usuario_id, conteudo, atualizado) VALUES(%s, %s, now())
               ON CONFLICT(usuario_id) DO UPDATE SET conteudo=EXCLUDED.conteudo, atualizado=now()""",
            (uid, Jsonb(d)),
        )
    return jsonify(ok=True)


def linha_usuario(c, uid):
    return c.execute(
        "SELECT email, acesso_ate, pago_alguma_vez, asaas_assinatura FROM usuarios WHERE id=%s", (uid,)
    ).fetchone()


def calcular_plano(linha):
    email, ate, pago, sub = linha
    base = {"preco": PRECO, "pago": bool(pago), "assinatura": bool(sub)}
    if email in ADMINS:
        return {**base, "ativo": True, "admin": True, "dias": 999}
    if not ate:
        return {**base, "ativo": False, "dias": 0}
    agora = datetime.datetime.now(datetime.timezone.utc)
    ativo = agora <= ate + datetime.timedelta(days=GRACA_DIAS)
    dias = max(0, math.ceil((ate - agora).total_seconds() / 86400))
    return {**base, "ativo": ativo, "dias": dias}


class ErroAsaas(Exception):
    pass


def asaas(metodo, caminho, corpo=None):
    if not ASAAS_KEY:
        raise ErroAsaas("Pagamentos ainda não configurados.")
    req = urllib.request.Request(
        ASAAS_URL + caminho,
        method=metodo,
        data=json.dumps(corpo).encode() if corpo is not None else None,
        headers={"access_token": ASAAS_KEY, "Content-Type": "application/json", "User-Agent": "bancada/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            erros = json.loads(e.read()).get("errors") or []
        except Exception:
            erros = []
        msg = "; ".join(x.get("description", "") for x in erros) or f"Erro {e.code} no Asaas."
        print("Asaas erro:", e.code, msg, flush=True)
        raise ErroAsaas(msg)
    except Exception as e:
        print("Asaas falha:", e, flush=True)
        raise ErroAsaas("Não foi possível falar com o Asaas agora.")


@app.post("/api/assinar")
def assinar():
    uid = session.get("uid")
    if not uid or not DB:
        return jsonify(erro="Não autenticado."), 401
    if not limite("ass:" + str(uid), 10):
        return jsonify(erro="Muitas tentativas. Tente mais tarde."), 429
    d = request.get_json(silent=True) or {}
    nome = str(d.get("nome", "")).strip()[:100]
    forma = "CREDIT_CARD" if d.get("forma") == "CREDIT_CARD" else "PIX"
    doc = re.sub(r"\D", "", str(d.get("cpfcnpj", "")))
    with db() as c:
        email, ate, cli, sub = c.execute(
            "SELECT email, acesso_ate, asaas_cliente, asaas_assinatura FROM usuarios WHERE id=%s", (uid,)
        ).fetchone()
    try:
        if sub:
            atual = asaas("GET", f"/subscriptions/{sub}")
            if atual.get("deleted") or atual.get("billingType") != forma:
                if not atual.get("deleted"):
                    asaas("DELETE", f"/subscriptions/{sub}")
                with db() as c:
                    c.execute("UPDATE usuarios SET asaas_assinatura=NULL WHERE id=%s", (uid,))
                sub = None
        if not sub:
            if len(nome) < 3 or len(doc) not in (11, 14):
                return jsonify(erro="Informe o nome e o CPF ou CNPJ para a cobrança."), 400
            if not cli:
                cli = asaas("POST", "/customers", {"name": nome, "email": email, "cpfCnpj": doc, "externalReference": str(uid)})["id"]
                with db() as c:
                    c.execute("UPDATE usuarios SET asaas_cliente=%s WHERE id=%s", (cli, uid))
            hoje = datetime.date.today()
            venc = max(hoje, ate.date()) if ate else hoje
            sub = asaas("POST", "/subscriptions", {
                "customer": cli, "billingType": forma, "value": PRECO, "cycle": "MONTHLY",
                "nextDueDate": venc.isoformat(), "description": "Bancada - assinatura mensal",
                "externalReference": str(uid),
            })["id"]
            with db() as c:
                c.execute("UPDATE usuarios SET asaas_assinatura=%s WHERE id=%s", (sub, uid))
        lista = asaas("GET", f"/subscriptions/{sub}/payments?limit=10").get("data", [])
    except ErroAsaas as e:
        return jsonify(erro=str(e)), 502
    abertos = sorted([p for p in lista if p.get("status") in ("PENDING", "OVERDUE")], key=lambda p: p.get("dueDate", ""))
    if abertos and abertos[0].get("invoiceUrl"):
        if forma == "PIX":
            try:
                asaas("GET", f"/payments/{abertos[0]['id']}/pixQrCode")
            except ErroAsaas as e:
                return jsonify(erro=f"O Pix não está disponível nesta conta do Asaas ({e}). Cadastre uma chave Pix no painel do Asaas."), 502
        return jsonify(ok=True, url=abertos[0]["invoiceUrl"])
    if lista:
        return jsonify(ok=True, url=None, mensagem="Sua assinatura está em dia.")
    return jsonify(erro="A cobrança está sendo gerada. Tente de novo em alguns instantes."), 502


@app.post("/api/cancelar")
def cancelar():
    uid = session.get("uid")
    if not uid or not DB:
        return jsonify(erro="Não autenticado."), 401
    with db() as c:
        sub = c.execute("SELECT asaas_assinatura FROM usuarios WHERE id=%s", (uid,)).fetchone()[0]
    if not sub:
        return jsonify(ok=True)
    try:
        asaas("DELETE", f"/subscriptions/{sub}")
    except ErroAsaas as e:
        return jsonify(erro=str(e)), 502
    with db() as c:
        c.execute("UPDATE usuarios SET asaas_assinatura=NULL WHERE id=%s", (uid,))
    return jsonify(ok=True)


@app.post("/webhook/asaas")
def webhook_asaas():
    if not ASAAS_WEBHOOK_TOKEN:
        return "", 500
    recebido = request.headers.get("asaas-access-token", "")
    if not hmac.compare_digest(recebido.encode(), ASAAS_WEBHOOK_TOKEN.encode()):
        return "", 401
    d = request.get_json(silent=True) or {}
    if d.get("event") not in ("PAYMENT_CONFIRMED", "PAYMENT_RECEIVED"):
        return jsonify(received=True)
    pid = (d.get("payment") or {}).get("id")
    if not pid:
        return jsonify(received=True)
    try:
        p = asaas("GET", f"/payments/{pid}")
    except ErroAsaas:
        return "", 500
    if p.get("status") not in ("CONFIRMED", "RECEIVED", "RECEIVED_IN_CASH"):
        return jsonify(received=True)
    with db() as c:
        u = c.execute("SELECT id FROM usuarios WHERE asaas_cliente=%s", (p.get("customer"),)).fetchone()
        if not u:
            print("Webhook: pagamento sem usuário correspondente:", pid, flush=True)
            return jsonify(received=True)
        novo = c.execute(
            "INSERT INTO pagamentos(id, usuario_id, valor) VALUES(%s, %s, %s) ON CONFLICT DO NOTHING RETURNING id",
            (pid, u[0], p.get("value")),
        ).fetchone()
        if novo:
            c.execute(
                "UPDATE usuarios SET acesso_ate = GREATEST(COALESCE(acesso_ate, now()), now()) + interval '1 month', pago_alguma_vez = TRUE WHERE id=%s",
                (u[0],),
            )
            print("Pagamento registrado:", pid, flush=True)
    return jsonify(received=True)


@app.post("/api/senha")
def trocar_senha():
    uid = session.get("uid")
    if not uid or not DB:
        return jsonify(erro="Não autenticado."), 401
    if not limite("sen:" + str(uid), 10):
        return jsonify(erro="Muitas tentativas. Tente mais tarde."), 429
    d = request.get_json(silent=True) or {}
    atual = str(d.get("atual", ""))[:200]
    nova = str(d.get("nova", ""))[:200]
    if len(nova) < 8:
        return jsonify(erro="A nova senha precisa ter pelo menos 8 caracteres."), 400
    with db() as c:
        h = c.execute("SELECT senha_hash FROM usuarios WHERE id=%s", (uid,)).fetchone()
        if not h or not check_password_hash(h[0], atual):
            return jsonify(erro="A senha atual está incorreta."), 403
        c.execute("UPDATE usuarios SET senha_hash=%s WHERE id=%s", (generate_password_hash(nova), uid))
    return jsonify(ok=True)


@app.post("/api/esqueci")
def esqueci():
    if not DB or not limite("esq:" + ip(), 5):
        return jsonify(ok=True)
    email, _ = credenciais()
    if EMAIL_RE.match(email):
        with db() as c:
            u = c.execute("SELECT 1 FROM usuarios WHERE email=%s", (email,)).fetchone()
        if u:
            print("REDEFINIR SENHA:", email, flush=True)
            threading.Thread(
                target=enviar_email,
                args=(f"Pedido de nova senha para a conta: {email}", "", "Pedido de nova senha no Bancada"),
                daemon=True,
            ).start()
    return jsonify(ok=True)


@app.post("/admin/redefinir")
def admin_redefinir():
    if not ADMIN_TOKEN:
        return "", 404
    if not limite("adm:" + ip(), 10):
        return "", 429
    if not hmac.compare_digest(request.headers.get("x-admin-token", "").encode(), ADMIN_TOKEN.encode()):
        return "", 401
    email, _ = credenciais()
    temp = secrets.token_urlsafe(9)
    with db() as c:
        r = c.execute(
            "UPDATE usuarios SET senha_hash=%s WHERE email=%s RETURNING id", (generate_password_hash(temp), email)
        ).fetchone()
    if not r:
        return jsonify(erro="Usuário não encontrado."), 404
    return jsonify(email=email, senha_temporaria=temp)


def enviar_email(texto, contato, assunto="Nova sugestão no Bancada"):
    if not (KEY and DESTINO):
        print("E-mail não configurado (faltam RESEND_API_KEY e FEEDBACK_TO).", flush=True)
        return
    corpo = {
        "from": "Bancada <onboarding@resend.dev>",
        "to": [DESTINO],
        "subject": assunto,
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

import base64
from flask import Response

ICONES = {
    192: base64.b64decode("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"),
    512: base64.b64decode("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"),
}
MANIFESTO = {
    "name": "Bancada",
    "short_name": "Bancada",
    "description": "Serviços e orçamentos da sua assistência técnica",
    "lang": "pt-BR",
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "background_color": "#0E2A47",
    "theme_color": "#0E2A47",
    "icons": [
        {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
        {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
        {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
    ],
}
SW = """const C='bancada-v1';
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{
 const u=new URL(e.request.url);
 if(e.request.method!=='GET'||u.origin!==location.origin||u.pathname.startsWith('/api/'))return;
 e.respondWith(fetch(e.request).then(r=>{const c=r.clone();caches.open(C).then(x=>x.put(e.request,c));return r}).catch(()=>caches.match(e.request).then(r=>r||caches.match('/'))));
});
"""


@app.get("/manifest.webmanifest")
def manifesto():
    return Response(json.dumps(MANIFESTO), mimetype="application/manifest+json", headers={"Cache-Control": "no-cache"})


@app.get("/sw.js")
def service_worker():
    return Response(SW, mimetype="text/javascript", headers={"Cache-Control": "no-cache"})


@app.get("/icon-<int:n>.png")
def icone(n):
    if n not in ICONES:
        return "", 404
    return Response(ICONES[n], mimetype="image/png", headers={"Cache-Control": "public, max-age=86400"})


RESPONSAVEL = "Leandro Henrique Cabral de Abreu"
EMAIL_CONTATO = "cg653537@gmail.com"
VERSAO_TERMOS = "2026-11-30"

ESTILO = """<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>:root{color-scheme:light dark;--bg:#F2F5F8;--ink:#0E2238;--mut:#566A7F;--lk:#0E2A47}
@media (prefers-color-scheme:dark){:root{--bg:#0B1622;--ink:#E9F0F7;--mut:#8DA2B5;--lk:#FFC21A}}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 system-ui,"Segoe UI",sans-serif}
main{max-width:720px;margin:0 auto;padding:20px 18px 60px}h1{font-size:26px;margin:.4em 0 .2em}h2{font-size:18px;margin:1.6em 0 .3em}
p,li{margin:.5em 0}.mut{color:var(--mut);font-size:14px}a{color:var(--lk);font-weight:600}</style>"""


def pagina(titulo, corpo):
    html = f"<!DOCTYPE html><html lang='pt-BR'><head><title>{titulo} - Bancada</title>{ESTILO}</head><body><main><a href='/'>&larr; Voltar ao Bancada</a><h1>{titulo}</h1><p class='mut'>Versão de {VERSAO_TERMOS[8:]}/{VERSAO_TERMOS[5:7]}/{VERSAO_TERMOS[:4]}</p>{corpo}</main></body></html>"
    return Response(html, mimetype="text/html", headers={"Cache-Control": "no-cache"})


@app.get("/termos")
def termos():
    return pagina("Termos de Uso", f"""
<h2>1. Quem somos</h2><p>O Bancada é um serviço online operado por {RESPONSAVEL}, de Manaus/AM. Contato: {EMAIL_CONTATO}.</p>
<h2>2. O que é o serviço</h2><p>Uma ferramenta para assistências técnicas registrarem serviços, montarem orçamentos, gerarem PDF e enviarem mensagens por WhatsApp.</p>
<h2>3. Sua conta</h2><p>Use um e-mail verdadeiro e uma senha que só você conheça. Você é responsável por tudo o que acontece na sua conta. O serviço é destinado a maiores de 18 anos ou a quem represente uma empresa.</p>
<h2>4. Uso permitido</h2><p>Não use o Bancada para fins ilegais, não tente invadir ou prejudicar o sistema e não cadastre dados de pessoas sem motivo legítimo.</p>
<h2>5. Os dados dos seus clientes</h2><p>Você é responsável pelas informações que cadastra, inclusive os dados dos seus clientes, e deve usá-las apenas para executar e cobrar os serviços. O Bancada guarda esses dados em seu nome, só para exibi-los a você. Evite registrar a senha ou o padrão de desbloqueio do aparelho, a menos que seja indispensável.</p>
<h2>6. Orçamentos e documentos</h2><p>Os documentos são gerados a partir do que você digita. Preços, prazos e garantias são de sua responsabilidade. Eles não substituem nota fiscal nem têm garantia de validade fiscal.</p>
<h2>7. Disponibilidade e backup</h2><p>O Bancada está em fase inicial. Fazemos o possível para mantê-lo no ar e seguro, mas não garantimos funcionamento ininterrupto. Use o botão de backup em Minha empresa de tempos em tempos.</p>
<h2>8. Teste grátis, preço e cancelamento</h2><p>Toda conta nova tem um período de teste grátis. Depois dele, o uso depende de uma assinatura mensal, com o valor mostrado antes da contratação. Os pagamentos são processados pelo Asaas (Pix ou cartão de crédito). Você pode cancelar quando quiser pelo app, e o acesso continua até o fim do período já pago. Pedidos de reembolso serão analisados conforme a lei.</p>
<h2>9. Responsabilidade</h2><p>Na medida permitida pela lei, não nos responsabilizamos por perdas indiretas, como lucros que deixaram de ser obtidos por indisponibilidade do serviço. Isso não exclui responsabilidades que a lei não permite afastar.</p>
<h2>10. Encerramento</h2><p>Você pode pedir a exclusão da sua conta e dos seus dados pelo e-mail acima. Podemos suspender contas que violem estes termos.</p>
<h2>11. Mudanças</h2><p>Podemos atualizar estes termos. Mudanças relevantes serão avisadas no app.</p>
<h2>12. Lei e foro</h2><p>Valem as leis do Brasil. Fica eleito o foro de Manaus/AM, ressalvado o direito do consumidor de propor ação no foro do seu domicílio.</p>""")


@app.get("/privacidade")
def privacidade():
    return pagina("Política de Privacidade", f"""
<h2>1. Quem é o responsável</h2><p>{RESPONSAVEL}, de Manaus/AM, pelo e-mail {EMAIL_CONTATO}. Este texto segue a Lei Geral de Proteção de Dados (LGPD).</p>
<h2>2. Quais dados coletamos</h2><ul>
<li><b>Conta:</b> seu e-mail e sua senha (guardada de forma criptografada, nunca em texto aberto), e a data em que você aceitou estes textos.</li>
<li><b>O que você cadastra:</b> dados da sua empresa (nome, telefone, CPF/CNPJ, logo) e dos serviços, incluindo nome e telefone dos seus clientes, aparelho, defeito, acessórios, valores e o que mais você digitar.</li>
<li><b>Cobrança:</b> o nome e o CPF/CNPJ que você informar para a assinatura, enviados ao Asaas, e o histórico de pagamentos. Não guardamos dados de cartão.</li>
<li><b>Sugestões:</b> o texto e o contato opcional que você enviar pela caixa Sugerir melhoria.</li>
<li><b>Dados técnicos:</b> endereço IP e registros do servidor, usados para segurança e para limitar abusos.</li></ul>
<p>Usamos apenas o cookie necessário para manter você conectado. Não usamos cookies de publicidade.</p>
<h2>3. Para que usamos</h2><p>Para criar e manter sua conta, salvar seus dados, permitir o uso do app, responder sugestões e proteger o sistema. As bases legais são a execução do serviço que você contratou, o nosso interesse legítimo em segurança e, no caso das sugestões, o seu consentimento.</p>
<h2>4. Com quem compartilhamos</h2><p>Não vendemos dados. Usamos prestadores de infraestrutura: o Railway (hospedagem e banco de dados), o Resend (envio do e-mail das sugestões) e o Asaas (cobrança e pagamentos). Esses servidores podem ficar fora do Brasil, como nos Estados Unidos.</p>
<h2>5. Por quanto tempo guardamos</h2><p>Enquanto sua conta existir. Quando você pedir a exclusão, apagamos seus dados, salvo o que a lei exigir que seja mantido.</p>
<h2>6. Seus direitos</h2><p>Você pode pedir confirmação de que tratamos seus dados, acesso, correção, eliminação, portabilidade, informação sobre compartilhamento e a revogação do consentimento. Escreva para {EMAIL_CONTATO}.</p>
<h2>7. Clientes das assistências</h2><p>Se você é cliente de uma assistência que usa o Bancada, essa assistência é quem decide como usar seus dados. Fale primeiro com ela. Podemos ajudar no que estiver ao nosso alcance.</p>
<h2>8. Segurança</h2><p>Usamos conexão segura (HTTPS) e senhas criptografadas. Nenhum sistema é totalmente imune a falhas, e você deve evitar senhas fáceis.</p>
<h2>9. Menores de idade</h2><p>O Bancada não é destinado a menores de 18 anos.</p>
<h2>10. Mudanças</h2><p>Podemos atualizar esta política e avisaremos no app quando houver mudança relevante.</p>""")


if __name__ == "__main__":
    from waitress import serve
    serve(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8080)))
