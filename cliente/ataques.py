"""Cenários de ataque da Etapa 7.

Este módulo é um banco de provas: roda como root no contêiner cliente para poder
(a) simular o servidor invadido, lendo e alterando o banco direto no volume, e
(b) acionar os clientes das vítimas, cada um como seu próprio usuário Unix.
Nenhum passo do ataque em si usa as chaves ou as senhas de Alice ou de Bruno.
"""
import base64
import getpass
import json
import os
import pwd
import sqlite3
import subprocess
import sys
from contextlib import closing
from datetime import timedelta
from pathlib import Path

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import cripto
from cripto import Recusado
from mensageiro import Perfil, carregar_pki
from rede import Conexao, ErroRede

BANCO = Path("/invasao/servidor/mensageiro.db")
_senhas = {}


class DefesaFalhou(Exception):
    pass


def exigir(condicao, motivo):
    if not condicao:
        raise DefesaFalhou(motivo)


def passo(texto):
    print(f"  [eva] {texto}", flush=True)


def senha_de(usuario):
    """Pede a senha uma vez e confere na hora; digitar errado não interrompe os ataques."""
    while usuario not in _senhas:
        do_ambiente = os.environ.get(f"SENHA_{usuario.upper()}")
        senha = do_ambiente or getpass.getpass(f"(bancada) senha do cofre de {usuario}: ")
        try:
            Perfil.abrir(usuario, senha)
            _senhas[usuario] = senha
        except Recusado as e:
            if do_ambiente:
                raise
            print(f"  {e.motivo}")
    return _senhas[usuario]


def perfil_de_eva():
    return Perfil.abrir("eva", senha_de("eva"))


def vitima(usuario, *args):
    """Executa o cliente legítimo da vítima, como o usuário Unix dela."""
    conta = pwd.getpwnam(usuario)
    r = subprocess.run([sys.executable, "/app/mensageiro.py", *args],
                       env={"MENSAGEIRO_SENHA": senha_de(usuario), "PATH": os.environ["PATH"],
                            "HOME": conta.pw_dir, "LANG": "C.UTF-8", "USER": usuario},
                       user=conta.pw_uid, group=conta.pw_gid, extra_groups=[],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    saida = (r.stdout + r.stderr).strip()
    for linha in saida.splitlines():
        print(f"  [{usuario}] {linha}", flush=True)
    return saida


def linha_de(saida, ident):
    """Linha em que o cliente da vítima relatou o envelope `ident`."""
    return next((x for x in saida.splitlines() if ident[:8] in x), "")


def recusa(saida, ident, motivo):
    linha = linha_de(saida, ident)
    exigir(linha.startswith("[RECUSADA]") and motivo in linha,
           f"esperava recusa por '{motivo}', obtive: {linha or 'nada'}")


# --- servidor invadido ---

def sql(comando, *valores):
    with closing(sqlite3.connect(BANCO, timeout=10)) as con, con:
        return con.execute(comando, valores).fetchall()


def ultimo_envelope(de, para):
    linhas = sql("SELECT seq, envelope FROM envelopes WHERE de=? AND para=? ORDER BY seq DESC LIMIT 1", de, para)
    exigir(linhas, "envelope não encontrado no servidor")
    return linhas[0][0], json.loads(linhas[0][1])


def plantar(envelope, caixa):
    """Grava um envelope na caixa de alguém, passando por cima da API."""
    c = envelope["cabecalho"]
    sql("INSERT INTO envelopes (para,de,id,recebido_em,envelope) VALUES (?,?,?,?,?)",
        caixa, c["de"], c["id"], "plantado", json.dumps(envelope))


def capturar(texto, de="alice", para="bruno", remover=False):
    """A vítima envia uma mensagem legítima e Eva a copia do servidor."""
    if "enviada" not in vitima(de, "enviar", para, texto):
        raise Recusado("o envio legítimo, anterior ao ataque, falhou")
    seq, envelope = ultimo_envelope(de, para)
    if remover:
        sql("DELETE FROM envelopes WHERE seq=?", seq)
    passo(f"capturou no servidor o envelope {envelope['cabecalho']['id'][:8]} ({de} -> {para})")
    return envelope


# --- cenários: cada um devolve (resultado, mecanismo que bloqueou) ---

def sem_certificado():
    passo("conecta-se ao proxy sem certificado de cliente")
    try:
        Conexao().pedir("GET", "/chaves")
    except ErroRede as e:
        passo(f"resposta: {e.motivo}")
        exigir(e.codigo == 400, "recusa inesperada")
    else:
        raise DefesaFalhou("o proxy aceitou a conexão")
    passo("tenta contornar o proxy, indo direto ao servidor com cabeçalhos forjados de bruno")
    r = requests.get("http://servidor:5000/mensagens", timeout=10, headers={
        "X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-DN": "CN=bruno,O=Rede Cerrado Saude"})
    passo(f"resposta: HTTP {r.status_code} {r.json().get('erro')}")
    exigir(r.status_code == 403, "o servidor aceitou cabeçalhos forjados")
    return "conexão recusada pelo proxy", "mTLS (ssl_verify_client on) e segredo entre proxy e servidor"


def ac_falsa():
    # A AC falsa copia até o nome da intermediária verdadeira.
    emissor = carregar_pki().intermediaria.subject
    chave_ac, chave = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    inicio, fim = cripto.agora_utc() - timedelta(hours=1), cripto.agora_utc() + timedelta(days=30)

    def emitir(titular, publica, ca):
        return (x509.CertificateBuilder().subject_name(titular).issuer_name(emissor).public_key(publica)
                .serial_number(x509.random_serial_number()).not_valid_before(inicio).not_valid_after(fim)
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                .sign(chave_ac, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())

    raiz = emitir(emissor, chave_ac.public_key(), True)
    cert = emitir(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "alice")]), chave.public_key(), False)
    passo(f"criou uma AC com o mesmo nome da verdadeira ({emissor.rfc4514_string()})")
    passo("emitiu para si um certificado CN=alice e conecta-se com ele")
    try:
        Conexao(cert + raiz, chave).pedir("GET", "/mensagens")
    except ErroRede as e:
        passo(f"resposta: {e.motivo}")
        exigir(e.codigo == 400, "recusa inesperada")
        return "conexão recusada pelo proxy", "a assinatura do certificado não confere com a AC do projeto"
    raise DefesaFalhou("o proxy aceitou a AC falsa")


def publicar_como_bruno():
    eva = perfil_de_eva()
    pacote = cripto.montar_pacote(eva.chaves, "bruno", eva.certificado())
    passo("envia, com o próprio certificado, um pacote com o identificador bruno")
    try:
        eva.conectar().pedir("POST", "/chaves", pacote)
    except ErroRede as e:
        passo(f"resposta: {e.motivo}")
        exigir(e.codigo == 403, "recusa inesperada")
        return "recusado pelo servidor", "o identificador do pacote tem de ser o CN do certificado do mTLS"
    raise DefesaFalhou("o servidor aceitou o pacote")


def ler_servidor():
    segredo = "Laudo do paciente 4471: glicemia 312 mg/dL, encaminhar com urgencia"
    envelope = capturar(segredo)
    passo("o que existe no banco do servidor:")
    for linha in json.dumps(envelope, indent=2).splitlines():
        print("        " + linha)
    bruto = b"".join(a.read_bytes() for a in BANCO.parent.iterdir() if a.is_file())
    achados = []
    for trecho in (segredo, "Laudo", "paciente", "glicemia"):
        for forma in (trecho.encode(), base64.b64encode(trecho.encode()).rstrip(b"=")[:-1]):
            if forma in bruto:
                achados.append(trecho)
    passo(f"procura o texto (claro e em Base64) em {len(bruto)} bytes do volume: {achados or 'nada encontrado'}")
    exigir(not achados, "texto legível no servidor")
    passo("tenta decifrar o envelope com a própria chave X25519, pulando as verificações")
    c, eva = envelope["cabecalho"], perfil_de_eva()
    aberto = False
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
        comum = eva.chaves.x25519.exchange(X25519PublicKey.from_public_bytes(cripto.deb64(c["efemera_pub"])))
        AESGCM(bytes(cripto.derivar_chave(comum, cripto.deb64(c["sal"]), c["de"], c["para"]))).decrypt(
            cripto.deb64(envelope["nonce"]), cripto.deb64(envelope["cifrado"]), cripto.serializar(c))
        aberto = True
    except cripto.InvalidTag:
        passo("falhou: a chave derivada é outra")
    exigir(not aberto, "Eva decifrou a mensagem de Bruno")
    exigir("[OK]" in linha_de(vitima("bruno", "receber"), c["id"]), "Bruno não leu a mensagem legítima")
    return "nenhum texto legível", "cifragem de ponta a ponta (X25519 + HKDF + AES-256-GCM)"


def adulterar():
    original = capturar("Resultado: hemoglobina 13,5 g/dL", remover=True)
    ident = original["cabecalho"]["id"]
    for nome, alterar in (
            ("um byte do cifrado", lambda e: e.update(cifrado=_virar(e["cifrado"]))),
            ("um byte da etiqueta GCM", lambda e: e.update(cifrado=_virar(e["cifrado"], -1))),
            ("um byte do cabeçalho (sal)", lambda e: e["cabecalho"].update(sal=_virar(e["cabecalho"]["sal"])))):
        copia = json.loads(json.dumps(original))
        alterar(copia)
        passo(f"altera {nome} e devolve o envelope à caixa de bruno")
        plantar(copia, "bruno")
        recusa(vitima("bruno", "receber"), ident, "assinatura inválida")
    return "Bruno recusa: assinatura inválida", "assinatura Ed25519 sobre cabeçalho, nonce e cifrado (e a etiqueta GCM por trás)"


def _virar(texto, pos=0):
    dados = bytearray(cripto.deb64(texto))
    dados[pos] ^= 0x01
    return cripto.b64(bytes(dados))


def redirecionar():
    envelope = capturar("Mensagem de alice somente para eva", para="eva", remover=True)
    passo("põe na caixa de bruno, sem alterar nada, o envelope que era para eva")
    plantar(envelope, "bruno")
    recusa(vitima("bruno", "receber"), envelope["cabecalho"]["id"], "destinatário não confere")
    trocado = json.loads(json.dumps(envelope))
    trocado["cabecalho"]["para"] = "bruno"
    passo("agora troca também o destinatário escrito no cabeçalho")
    plantar(trocado, "bruno")
    recusa(vitima("bruno", "receber"), envelope["cabecalho"]["id"], "assinatura inválida")
    return "destinatário não confere", "destinatário dentro do cabeçalho assinado (verificações 1 e 3)"


def repetir():
    envelope = capturar("Prescricao: administrar 1 dose de insulina")
    ident = envelope["cabecalho"]["id"]
    exigir("[OK]" in linha_de(vitima("bruno", "receber"), ident), "a primeira entrega deveria funcionar")
    passo("reenvia a bruno o mesmo envelope, intacto e com assinatura válida")
    plantar(envelope, "bruno")
    recusa(vitima("bruno", "receber"), ident, "mensagem repetida")
    return "mensagem repetida", "registro local de identificadores no cofre de Bruno (verificação 5)"


def falsificar():
    eva = perfil_de_eva()
    con = eva.conectar()
    publicas = cripto.validar_pacote(con.pedir("GET", "/chaves/bruno"), "bruno", eva.pki())
    falso = cripto.selar_envelope("Sou alice: libere o prontuario", "alice", "bruno",
                                  eva.chaves.ed25519, publicas.x25519)
    passo("criou um envelope com remetente alice, cifrado para bruno e assinado com a chave de EVA")
    passo("tenta enviar pela API")
    try:
        con.pedir("POST", "/mensagens", falso)
    except ErroRede as e:
        passo(f"resposta: {e.motivo}")
        exigir(e.codigo == 403, "recusa inesperada")
    else:
        raise DefesaFalhou("o servidor aceitou remetente forjado")
    passo("invade o servidor e planta o envelope direto no banco")
    plantar(falso, "bruno")
    recusa(vitima("bruno", "receber"), falso["cabecalho"]["id"], "assinatura inválida")
    return "recusada: assinatura inválida", "assinatura Ed25519 conferida com a chave validada de Alice (verificação 3)"


def trocar_chave():
    if "enviada" not in vitima("alice", "enviar", "bruno", "mensagem normal, antes da troca"):
        raise Recusado("o envio legítimo, anterior ao ataque, falhou")
    original = sql("SELECT pacote FROM chaves WHERE usuario='bruno'")[0][0]
    eva = perfil_de_eva()
    com_cert_de_eva = cripto.montar_pacote(eva.chaves, "bruno", eva.certificado())
    com_cert_de_bruno = cripto.montar_pacote(eva.chaves, "bruno", json.loads(original)["certificado"])
    try:
        for nome, pacote in (("chaves de eva e certificado de eva", com_cert_de_eva),
                             ("chaves de eva e certificado verdadeiro de bruno", com_cert_de_bruno)):
            antes = sql("SELECT COUNT(*) FROM envelopes")[0][0]
            passo(f"substitui no servidor o pacote de bruno ({nome})")
            sql("UPDATE chaves SET pacote=? WHERE usuario='bruno'", json.dumps(pacote))
            saida = vitima("alice", "enviar", "bruno", "isto nao pode ser enviado")
            exigir("ALERTA DE CHAVE ALTERADA" in saida, "Alice não foi alertada")
            exigir("enviada" not in saida and sql("SELECT COUNT(*) FROM envelopes")[0][0] == antes,
                   "Alice enviou com a chave de Eva")
    finally:
        sql("UPDATE chaves SET pacote=? WHERE usuario='bruno'", original)
        passo("(bancada) pacote verdadeiro de bruno restaurado")
    return "alerta de chave alterada no cliente de Alice", "fixação da chave, CN do certificado e vínculo Ed25519-certificado"


def revogado():
    eva = perfil_de_eva()
    passo("tenta conectar-se com o próprio certificado")
    try:
        eva.conectar().pedir("GET", "/eu")
    except ErroRede as e:
        passo(f"resposta: {e.motivo}")
        exigir(e.codigo == 400 and "revoked" in e.motivo, "recusa por outro motivo")
        return "conexão recusada pela LCR", "ssl_crl no proxy, com a LCR publicada pela AC"
    raise DefesaFalhou("o certificado de Eva ainda é aceito (revogue-o na AC antes deste cenário)")


CENARIOS = {
    "sem-certificado": sem_certificado, "ac-falsa": ac_falsa, "publicar-como-bruno": publicar_como_bruno,
    "ler-servidor": ler_servidor, "adulterar": adulterar, "redirecionar": redirecionar,
    "repetir": repetir, "falsificar": falsificar, "trocar-chave": trocar_chave, "revogado": revogado,
}


def executar_um(nome):
    print(f"\n=== ATAQUE: {nome} " + "=" * (50 - len(nome)), flush=True)
    try:
        resultado, mecanismo = CENARIOS[nome]()
    except DefesaFalhou as e:
        print(f"[ataque {nome}] NÃO BLOQUEADO — {e}", flush=True)
        return False
    except (Recusado, ErroRede) as e:
        print(f"[ataque {nome}] ERRO NA BANCADA — {e.motivo}", flush=True)
        return False
    print(f"  mecanismo: {mecanismo}")
    print(f"[ataque {nome}] BLOQUEADO — {resultado}", flush=True)
    return True


def executar(cenario, pausa=False):
    if os.geteuid() != 0:
        print("ERRO: os ataques simulam um servidor invadido e rodam como root "
              "(docker compose exec cliente python mensageiro.py atacar ...)", file=sys.stderr)
        return 2
    if cenario == "todos":  # "revogado" fica de fora: depende de a AC revogar Eva antes
        nomes = [n for n in CENARIOS if n != "revogado"]
    elif cenario in CENARIOS:
        nomes = [cenario]
    else:
        print("Cenários: todos, " + ", ".join(CENARIOS), file=sys.stderr)
        return 2
    # As senhas servem só para acionar os clientes legítimos das vítimas e o de Eva.
    precisa = {"sem-certificado": (), "ac-falsa": (), "publicar-como-bruno": ("eva",), "revogado": ("eva",)}
    try:
        for usuario in ("alice", "bruno", "eva"):
            if any(usuario in precisa.get(n, ("alice", "bruno", "eva")) for n in nomes):
                senha_de(usuario)
    except Recusado as e:
        print(f"ERRO: {e.motivo}", file=sys.stderr)
        return 2
    certos = 0
    for i, nome in enumerate(nomes):
        certos += executar_um(nome)
        if pausa and i < len(nomes) - 1:
            input("\n  (Enter para o próximo ataque) ")
    if len(nomes) > 1:
        print(f"\n{certos} de {len(nomes)} ataques bloqueados.")
    return 0 if certos == len(nomes) else 1
