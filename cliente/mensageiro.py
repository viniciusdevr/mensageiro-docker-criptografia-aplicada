#!/usr/bin/env python3
"""Mensageiro seguro: interface de linha de comando.

O usuário é o usuário Unix do contêiner (docker compose exec -u alice ...) ou --usuario.
A senha do cofre é perguntada; em testes, vem da variável MENSAGEIRO_SENHA.
"""
import argparse
import fcntl
import getpass
import os
import socket
import sys
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

import cripto
from cripto import Recusado
from rede import Conexao, ErroRede

DADOS = Path(os.environ.get("MENSAGEIRO_DADOS", "/dados"))
PUBLICO = Path(os.environ.get("MENSAGEIRO_PUBLICO", "/publico"))
TROCA = Path(os.environ.get("MENSAGEIRO_TROCA", "/troca"))


def pedir_senha(usuario, confirmar=False):
    senha = os.environ.get("MENSAGEIRO_SENHA")
    if senha is None:
        senha = getpass.getpass(f"Senha do cofre de {usuario}: ")
        if confirmar and senha != getpass.getpass("Repita a senha: "):
            raise Recusado("as senhas não conferem")
    if confirmar and len(senha) < 8:
        raise Recusado("a senha precisa de ao menos 8 caracteres")
    return senha


def carregar_pki():
    try:
        return cripto.Pki(*((PUBLICO / n).read_bytes() for n in
                            ("raiz.pem", "intermediaria.pem", "lcr_raiz.pem", "lcr_intermediaria.pem")))
    except FileNotFoundError:
        raise Recusado("a AC ainda não publicou seus certificados e LCRs") from None


def limpo(texto):
    """Remove caracteres de controle (evita que uma mensagem manipule o terminal)."""
    return "".join(c if c.isprintable() or c == "\n" else "?" for c in texto)


class Perfil:
    """Estado local de um usuário, sempre cifrado em disco (cofre.bin)."""

    def __init__(self, usuario, senha, estado):
        self.usuario, self.senha, self.estado = usuario, senha, estado
        self.chaves = cripto.Chaves.importar(estado["chaves"])

    @staticmethod
    def caminho(usuario):
        return DADOS / usuario / "cofre.bin"

    @classmethod
    def criar(cls, usuario, senha):
        estado = {"chaves": cripto.Chaves.gerar().exportar(), "raiz": None,
                  "fixadas": {}, "recebidas": {}, "mensagens": []}
        perfil = cls(usuario, senha, estado)
        perfil.salvar()
        return perfil

    @classmethod
    def abrir(cls, usuario, senha=None):
        senha = pedir_senha(usuario) if senha is None else senha
        try:
            arquivo = cls.caminho(usuario).read_bytes()
        except OSError:
            arquivo = b""
        return cls(usuario, senha, cripto.abrir_cofre(arquivo, senha, usuario))

    def salvar(self):
        destino = self.caminho(self.usuario)
        novo = destino.with_suffix(".novo")
        fd = os.open(novo, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(cripto.fechar_cofre(self.estado, self.senha, self.usuario))
            f.flush()
            os.fsync(f.fileno())
        os.replace(novo, destino)

    def pki(self):
        """Carrega a PKI e fixa a raiz: se ela for trocada, o cliente percebe."""
        pki = carregar_pki()
        if self.estado["raiz"] is None:
            self.estado["raiz"] = pki.impressao_da_raiz()
            self.salvar()
        elif self.estado["raiz"] != pki.impressao_da_raiz():
            raise Recusado("ALERTA: o certificado da AC raiz mudou", temporaria=True)
        return pki

    def certificado(self):
        try:
            pem = (TROCA / "cert" / f"{self.usuario}.pem").read_text()
        except FileNotFoundError:
            raise Recusado("a AC ainda não emitiu o seu certificado") from None
        return pem

    def conectar(self):
        return Conexao(self.certificado(), self.chaves.certificado)

    def registrar_log(self, texto):
        with open(DADOS / self.usuario / "registro.log", "a", encoding="utf-8") as f:
            f.write(f"{cripto.formatar_momento(cripto.agora_utc())} {limpo(texto)}\n")

    # --- pacotes alheios e fixação de chaves ---

    def obter_pacote(self, con, outro, perguntar):
        """Baixa, valida e fixa o pacote de `outro`. Nada do que o servidor diz é aceito sem conferir."""
        if not cripto.USUARIO.fullmatch(outro):
            raise Recusado("identificador de usuário inválido")
        try:
            pacote = con.pedir("GET", f"/chaves/{outro}")
        except ErroRede as e:
            if e.codigo == 404:
                raise Recusado(f"'{outro}' não publicou chaves", temporaria=True) from None
            raise
        impressao = cripto.impressao_digital(pacote)
        fixada = self.estado["fixadas"].get(outro)
        mudou = fixada is not None and fixada != impressao
        if mudou:  # o alerta vem antes de tudo: mesmo um pacote inválido é sinal de ataque
            print(f"*** ALERTA DE CHAVE ALTERADA: as chaves de '{outro}' mudaram! ***\n"
                  f"    fixada  : {fixada}\n    recebida: {impressao}", flush=True)
            self.registrar_log(f"chave alterada de {outro}: {fixada} -> {impressao}")
        publicas = cripto.validar_pacote(pacote, outro, self.pki())
        if mudou:
            if not perguntar:
                raise Recusado(f"chave alterada de '{outro}' (confira com a pessoa e use: confiar {outro})",
                               temporaria=True)
            print(f"    Confirme com '{outro}' por outro canal antes de aceitar.")
            if not sys.stdin.isatty() or input("    Digite CONFIRMO para aceitar a nova chave: ") != "CONFIRMO":
                raise Recusado(f"chave alterada de '{outro}' não foi confirmada", temporaria=True)
        if fixada != impressao:
            self.estado["fixadas"][outro] = impressao
            self.salvar()
            print(f"Chave de '{outro}' fixada: {impressao}")
        return publicas


@contextmanager
def trava(usuario):
    """Impede que dois comandos do mesmo usuário gravem o cofre ao mesmo tempo."""
    try:
        f = open(DADOS / usuario / ".trava", "w")
    except OSError:  # pasta de outra pessoa: mesma mensagem de senha errada
        raise Recusado("não foi possível abrir o cofre: usuário ou senha incorretos") from None
    with f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


# --------------------------------------------------------------------------
# Comandos
# --------------------------------------------------------------------------

def cmd_registrar(usuario, _args):
    if Perfil.caminho(usuario).exists():
        raise Recusado(f"'{usuario}' já está registrado")
    perfil = Perfil.criar(usuario, pedir_senha(usuario, confirmar=True))
    destino = TROCA / "csr" / f"{usuario}.csr"
    destino.write_bytes(cripto.gerar_csr(perfil.chaves, usuario))
    destino.chmod(0o644)
    print("Três pares de chaves gerados: P-256 (certificado), Ed25519 (assinatura) e X25519 (troca de chaves).")
    print(f"Chaves privadas cifradas em {Perfil.caminho(usuario)}")
    print(f"CSR enviado à AC: {destino}")
    print("SHA-256 da chave pública:", cripto.sha256_da_chave_publica(perfil.chaves.certificado.public_key()))
    print("Próximo passo: a AC emite o certificado e você executa 'publicar'.")


def cmd_publicar(usuario, _args):
    perfil = Perfil.abrir(usuario)
    pem = perfil.certificado()
    cert = perfil.pki().validar_usuario(pem, usuario)
    if cert.public_key() != perfil.chaves.certificado.public_key():
        raise Recusado("o certificado emitido não corresponde à sua chave")
    perfil.conectar().pedir("POST", "/chaves", cripto.montar_pacote(perfil.chaves, usuario, pem))
    print(f"Pacote de chaves de '{usuario}' publicado no diretório.")


def cmd_diretorio(usuario, _args):
    for item in Perfil.abrir(usuario).conectar().pedir("GET", "/chaves"):
        print(f"{item['usuario']:<12} publicado em {item['atualizado_em']}")


def cmd_conectar(usuario, _args):
    """Mostra os parâmetros da conexão e a identidade que o servidor enxerga."""
    perfil = Perfil.abrir(usuario)
    con = perfil.conectar()
    with socket.create_connection(("mensageiro.lab", 8443), timeout=10) as s:
        with con.ctx.wrap_socket(s, server_hostname="mensageiro.lab") as t:
            print(f"Versão: {t.version()}   Cifra: {t.cipher()[0]}")
    print("O servidor me vê como:", con.pedir("GET", "/eu"))


def cmd_enviar(usuario, args):
    if not cripto.USUARIO.fullmatch(args.destinatario):
        raise Recusado("identificador de usuário inválido")
    perfil = Perfil.abrir(usuario)
    con = perfil.conectar()
    # Passos 1 e 2: validar o pacote do destinatário e fixar a chave
    destino = perfil.obter_pacote(con, args.destinatario, perguntar=True)
    # Passos 3 a 8: efêmera, X25519, HKDF, cabeçalho, AES-GCM, Ed25519
    envelope = cripto.selar_envelope(args.texto, usuario, destino.usuario,
                                     perfil.chaves.ed25519, destino.x25519)
    # Passo 9: enviar
    con.pedir("POST", "/mensagens", envelope)
    print(f"Mensagem {envelope['cabecalho']['id'][:8]} enviada a '{destino.usuario}' (cifrada e assinada).")


def cmd_receber(usuario, _args):
    perfil = Perfil.abrir(usuario)
    con = perfil.conectar()
    pendentes = con.pedir("GET", "/mensagens")
    print(f"{len(pendentes)} envelope(s) pendente(s).")

    # Identificadores só precisam ser lembrados enquanto a janela de tempo os aceitaria.
    limite = cripto.agora_utc() - cripto.PASSADO_MAXIMO - timedelta(days=1)
    recebidas = {k: v for k, v in perfil.estado["recebidas"].items() if cripto.ler_momento(v) > limite}
    perfil.estado["recebidas"] = recebidas
    # Um pacote por remetente em cada execução.
    cache = {}

    def obter_remetente(nome):
        if nome not in cache:
            try:
                cache[nome] = perfil.obter_pacote(con, nome, perguntar=False)
            except Recusado as e:
                cache[nome] = e
        if isinstance(cache[nome], Recusado):
            raise cache[nome]
        return cache[nome]

    for item in pendentes:
        envelope = item["envelope"]
        cab = envelope.get("cabecalho") if isinstance(envelope, dict) else None
        ident = str(cab.get("id", "?"))[:8] if isinstance(cab, dict) else "?"
        ident = limpo(ident)
        try:
            cab, texto = cripto.abrir_envelope(
                envelope, usuario, perfil.chaves.x25519, obter_remetente,
                lambda de, i: f"{de}:{i}" in recebidas)
        except Recusado as e:
            print(f"[RECUSADA] {ident}: {e.motivo}" + (f" (verificação {e.verificacao})" if e.verificacao else ""))
            perfil.registrar_log(f"recusada {ident}: verificação {e.verificacao}: {e.motivo} | {e.detalhe}")
            if e.temporaria:
                continue  # o problema pode se resolver (ex.: confirmar troca de chave); fica no servidor
        else:
            # Primeiro grava (identificador + mensagem, no cofre cifrado), depois confirma.
            recebidas[f"{cab['de']}:{cab['id']}"] = cab["momento"]
            perfil.estado["mensagens"].append({"de": cab["de"], "momento": cab["momento"], "texto": texto})
            perfil.salvar()
            print(f"[OK] {ident} de {cab['de']} em {cab['momento']}: {limpo(texto)}")
        try:
            con.pedir("DELETE", f"/mensagens/{int(item['seq'])}")
        except ErroRede as e:
            perfil.registrar_log(f"não foi possível confirmar {ident}: {e.motivo}")
    perfil.salvar()


def cmd_historico(usuario, _args):
    perfil = Perfil.abrir(usuario)
    for m in perfil.estado["mensagens"]:
        print(f"{m['momento']} {m['de']}: {limpo(m['texto'])}")


def cmd_confiar(usuario, args):
    perfil = Perfil.abrir(usuario)
    perfil.obter_pacote(perfil.conectar(), args.outro, perguntar=True)
    print(f"Chave de '{args.outro}' confere com a fixada.")


def cmd_exportar_tls(usuario, args):
    """Para testes com curl/openssl: só em memória (/dev/shm) e com a chave cifrada pela senha do cofre."""
    pasta = Path("/dev/shm") / f"tls-{usuario}"
    if args.apagar:
        for n in ("cert.pem", "chave.pem"):
            (pasta / n).unlink(missing_ok=True)
        if pasta.exists():
            pasta.rmdir()
        print("Arquivos temporários apagados.")
        return
    perfil = Perfil.abrir(usuario)
    from cryptography.hazmat.primitives import serialization as s
    pasta.mkdir(mode=0o700, exist_ok=True)
    (pasta / "cert.pem").write_text(perfil.certificado())
    (pasta / "chave.pem").write_bytes(perfil.chaves.certificado.private_bytes(
        s.Encoding.PEM, s.PrivateFormat.PKCS8, s.BestAvailableEncryption(perfil.senha.encode())))
    print(f"{pasta}/cert.pem e {pasta}/chave.pem (cifrada com a senha do cofre, só em memória)")


def cmd_atacar(_usuario, args):
    import ataques
    sys.exit(ataques.executar(args.cenario, args.pausa))


def main():
    p = argparse.ArgumentParser(prog="mensageiro.py", description=__doc__)
    p.add_argument("--usuario", help="identificador (padrão: usuário Unix atual)")
    sub = p.add_subparsers(dest="comando", required=True)

    def comando(nome, funcao, ajuda):
        c = sub.add_parser(nome, help=ajuda)
        c.set_defaults(funcao=funcao)
        return c

    comando("registrar", cmd_registrar, "gera as chaves e o CSR").add_argument("nome")
    comando("publicar", cmd_publicar, "publica o pacote de chaves")
    comando("diretorio", cmd_diretorio, "lista quem publicou chaves")
    comando("conectar", cmd_conectar, "testa a conexão mTLS")
    c = comando("enviar", cmd_enviar, "envia uma mensagem cifrada")
    c.add_argument("destinatario")
    c.add_argument("texto")
    comando("receber", cmd_receber, "baixa, verifica e decifra as mensagens")
    comando("historico", cmd_historico, "mostra as mensagens guardadas no cofre")
    comando("confiar", cmd_confiar, "confere ou aceita a chave de alguém").add_argument("outro")
    comando("exportar-tls", cmd_exportar_tls, "para testes com curl").add_argument("--apagar", action="store_true")
    c = comando("atacar", cmd_atacar, "executa um cenário de ataque (Etapa 7)")
    c.add_argument("cenario")
    c.add_argument("--pausa", action="store_true", help="espera Enter entre os cenários")
    args = p.parse_args()

    usuario = getattr(args, "nome", None) or args.usuario or getpass.getuser()
    try:
        if args.comando == "atacar":
            cmd_atacar(usuario, args)
            return
        if not cripto.USUARIO.fullmatch(usuario) or usuario == "root":
            raise Recusado("informe o usuário (docker compose exec -u alice ... ou --usuario)")
        with trava(usuario):
            args.funcao(usuario, args)
    except (Recusado, ErroRede) as e:
        print(f"ERRO: {e.motivo}", file=sys.stderr)
        sys.exit(1)
    except (KeyboardInterrupt, EOFError):
        print("\ninterrompido", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    main()
