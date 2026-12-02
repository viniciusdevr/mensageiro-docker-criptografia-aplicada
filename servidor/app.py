"""Servidor do mensageiro: guarda o diretório de chaves públicas e as caixas de entrada.

Não possui chave alguma. Não decifra, não verifica assinaturas e não é confiável
para o conteúdo: só autoriza cada operação pela identidade que o proxy validou (mTLS).
"""
import hmac
import json
import os
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from flask import Flask, abort, g, jsonify, request

BANCO = os.environ.get("BANCO", "/dados/mensageiro.db")
SEGREDO = os.environ.get("SEGREDO_PROXY_SERVIDOR", "")
USUARIO = re.compile(r"[a-z][a-z0-9_-]{1,31}")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 256 * 1024
app.json.ensure_ascii = False


def conectar():
    con = sqlite3.connect(BANCO, timeout=10)
    con.row_factory = sqlite3.Row
    return con


with closing(conectar()) as _con, _con:
    _con.executescript("""
        CREATE TABLE IF NOT EXISTS chaves (
            usuario TEXT PRIMARY KEY, pacote TEXT NOT NULL, atualizado_em TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS envelopes (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            para TEXT NOT NULL, de TEXT NOT NULL, id TEXT NOT NULL,
            recebido_em TEXT NOT NULL, envelope TEXT NOT NULL,
            UNIQUE (para, de, id));
    """)


def agora():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def recusar(codigo, motivo):
    resposta = jsonify(erro=motivo)
    resposta.status_code = codigo
    abort(resposta)


@app.before_request
def autenticar():
    """Identidade = nome comum do certificado que o proxy verificou."""
    if request.path == "/saude":
        return
    # Só o proxy conhece o segredo: outro contêiner não consegue forjar os cabeçalhos.
    recebido = request.headers.get("X-Segredo-Proxy", "")
    if not SEGREDO or not hmac.compare_digest(recebido.encode(), SEGREDO.encode()):
        recusar(403, "requisição não veio do proxy")
    if request.headers.get("X-SSL-Client-Verify") != "SUCCESS":
        recusar(403, "certificado de cliente não verificado")
    nomes = re.findall(r"(?:^|,)CN=([^,]*)", request.headers.get("X-SSL-Client-DN", ""))
    if len(nomes) != 1 or not USUARIO.fullmatch(nomes[0]):
        recusar(403, "identidade inválida no certificado")
    g.usuario = nomes[0]


def corpo_json():
    dados = request.get_json(silent=True)
    if not isinstance(dados, dict):
        recusar(400, "JSON inválido")
    return dados


@app.get("/saude")
def saude():
    return jsonify(estado="ok")


@app.get("/eu")
def eu():
    return jsonify(usuario=g.usuario, serial=request.headers.get("X-SSL-Client-Serial"),
                   verificacao=request.headers.get("X-SSL-Client-Verify"))


# --- diretório de chaves públicas ---

@app.post("/chaves")
def publicar():
    pacote = corpo_json()
    if pacote.get("usuario") != g.usuario:
        recusar(403, f"o certificado é de '{g.usuario}', mas o pacote é de '{pacote.get('usuario')}'")
    with closing(conectar()) as con, con:
        con.execute("INSERT OR REPLACE INTO chaves VALUES (?,?,?)",
                    (g.usuario, json.dumps(pacote), agora()))
    return jsonify(estado="publicado"), 201


@app.get("/chaves")
def listar_chaves():
    with closing(conectar()) as con:
        linhas = con.execute("SELECT usuario, atualizado_em FROM chaves ORDER BY usuario").fetchall()
    return jsonify([dict(x) for x in linhas])


@app.get("/chaves/<usuario>")
def obter_chaves(usuario):
    with closing(conectar()) as con:
        linha = con.execute("SELECT pacote FROM chaves WHERE usuario=?", (usuario,)).fetchone()
    if not linha:
        recusar(404, "usuário sem pacote publicado")
    return app.response_class(linha["pacote"], mimetype="application/json")


# --- caixas de entrada ---

@app.post("/mensagens")
def receber_envelope():
    envelope = corpo_json()
    cab = envelope.get("cabecalho")
    if set(envelope) != {"cabecalho", "nonce", "cifrado", "assinatura"} or not isinstance(cab, dict):
        recusar(400, "envelope malformado")
    de, para, ident = cab.get("de"), cab.get("para"), cab.get("id")
    if not all(isinstance(x, str) for x in (de, para, ident)):
        recusar(400, "cabeçalho malformado")
    if de != g.usuario:
        recusar(403, f"o certificado é de '{g.usuario}', mas o remetente do cabeçalho é '{de}'")
    with closing(conectar()) as con, con:
        if not con.execute("SELECT 1 FROM chaves WHERE usuario=?", (para,)).fetchone():
            recusar(404, "destinatário desconhecido")
        try:
            con.execute("INSERT INTO envelopes (para,de,id,recebido_em,envelope) VALUES (?,?,?,?,?)",
                        (para, de, ident, agora(), json.dumps(envelope)))
        except sqlite3.IntegrityError:
            recusar(409, "envelope já armazenado")
    return jsonify(estado="armazenado"), 201


@app.get("/mensagens")
def caixa_de_entrada():
    with closing(conectar()) as con:
        linhas = con.execute("SELECT seq, envelope FROM envelopes WHERE para=? ORDER BY seq LIMIT 200",
                             (g.usuario,)).fetchall()
    return jsonify([{"seq": x["seq"], "envelope": json.loads(x["envelope"])} for x in linhas])


@app.delete("/mensagens/<int:seq>")
def confirmar(seq):
    with closing(conectar()) as con, con:
        n = con.execute("DELETE FROM envelopes WHERE seq=? AND para=?", (seq, g.usuario)).rowcount
    if not n:
        recusar(404, "envelope inexistente na sua caixa")
    return jsonify(estado="removido")
