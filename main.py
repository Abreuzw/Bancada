import os, json, time, threading, urllib.request
from flask import Flask, request, jsonify, send_from_directory

app = Flask(__name__)
BASE = os.path.dirname(os.path.abspath(__file__))
KEY = os.environ.get("RESEND_API_KEY", "")
DESTINO = os.environ.get("FEEDBACK_TO", "")
acessos = {}


@app.get("/")
def home():
    return send_from_directory(BASE, "index.html")


@app.get("/health")
def health():
    return "ok"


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
        headers={
            "Authorization": f"Bearer {KEY}",
            "Content-Type": "application/json",
            "User-Agent": "bancada/1.0",
        },
    )
    try:
        urllib.request.urlopen(req, timeout=10)
    except Exception as e:
        print("Falha ao enviar e-mail:", e, flush=True)


@app.post("/api/feedback")
def feedback():
    d = request.get_json(silent=True) or {}
    if d.get("site"):  # campo-isca contra robôs
        return jsonify(ok=True)
    texto = str(d.get("mensagem", "")).strip()[:2000]
    contato = str(d.get("contato", "")).strip()[:200]
    if len(texto) < 3:
        return jsonify(ok=False, erro="Escreva sua mensagem."), 400
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0].strip()
    agora = time.time()
    recentes = [t for t in acessos.get(ip, []) if agora - t < 3600]
    if len(recentes) >= 5:
        return jsonify(ok=False, erro="Muitas mensagens seguidas. Tente mais tarde."), 429
    acessos[ip] = recentes + [agora]
    print("FEEDBACK:", json.dumps({"mensagem": texto, "contato": contato}, ensure_ascii=False), flush=True)
    threading.Thread(target=enviar_email, args=(texto, contato), daemon=True).start()
    return jsonify(ok=True)


if __name__ == "__main__":
    from waitress import serve
    serve(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8080)))
