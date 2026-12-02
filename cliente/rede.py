"""Conexão HTTPS com mTLS. Confia SOMENTE na AC raiz do projeto."""
import os
import ssl

import requests
from cryptography.hazmat.primitives import serialization
from requests.adapters import HTTPAdapter

URL = os.environ.get("MENSAGEIRO_URL", "https://mensageiro.lab:8443")
RAIZ = os.environ.get("MENSAGEIRO_RAIZ", "/publico/raiz.pem")


class ErroRede(Exception):
    def __init__(self, motivo, codigo=0):
        super().__init__(motivo)
        self.motivo, self.codigo = motivo, codigo


def contexto_tls(cert_pem=None, chave=None):
    """cert_pem pode trazer a cadeia; a chave privada só passa por memória (memfd)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)   # exige certificado e confere o nome
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(RAIZ)
    if cert_pem:
        pem = cert_pem.encode() + chave.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        fd = os.memfd_create("mtls", os.MFD_CLOEXEC)   # arquivo anônimo em memória: nada vai a disco
        try:
            os.write(fd, pem)
            ctx.load_cert_chain(f"/proc/self/fd/{fd}")
        finally:
            os.close(fd)
    return ctx


class _Adaptador(HTTPAdapter):
    def __init__(self, ctx):
        self._ctx = ctx
        super().__init__()

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, ssl_context=self._ctx, **kwargs)


class Conexao:
    def __init__(self, cert_pem=None, chave=None):
        try:
            self.ctx = contexto_tls(cert_pem, chave)
        except FileNotFoundError:
            raise ErroRede("certificado da AC raiz não encontrado; crie a AC primeiro") from None
        self.sessao = requests.Session()
        self.sessao.trust_env = False
        self.sessao.verify = RAIZ
        self.sessao.mount("https://", _Adaptador(self.ctx))

    def pedir(self, metodo, caminho, corpo=None):
        try:
            r = self.sessao.request(metodo, URL + caminho, json=corpo, timeout=15,
                                    headers={"Connection": "close"})
        except requests.exceptions.SSLError as e:
            raise ErroRede(f"falha de TLS: {e}") from None
        except requests.exceptions.RequestException as e:
            raise ErroRede(f"não foi possível falar com o proxy: {e}") from None
        try:
            dados = r.json()
        except ValueError:
            dados = {}
        if r.status_code >= 400:
            motivo = dados.get("erro", "requisição recusada") if isinstance(dados, dict) else "recusada"
            if isinstance(dados, dict) and dados.get("motivo"):
                motivo += f" ({dados['motivo']})"
            raise ErroRede(f"HTTP {r.status_code}: {motivo}", r.status_code)
        return dados
