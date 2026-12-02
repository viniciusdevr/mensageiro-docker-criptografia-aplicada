"""Funções criptográficas do mensageiro.

Nada aqui implementa algoritmo: tudo é combinação da biblioteca `cryptography`
(X25519, HKDF, AES-GCM, Ed25519, ECDSA, scrypt, X.509).
"""
import base64
import binascii
import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PROTOCOLO = "mensageiro-v1"
VERSAO = 1
USUARIO = re.compile(r"[a-z][a-z0-9_-]{1,31}")
FUTURO_MAXIMO = timedelta(minutes=5)
PASSADO_MAXIMO = timedelta(days=7)
CAMPOS_CABECALHO = {"versao", "de", "para", "id", "momento", "efemera_pub", "sal"}
CAMPOS_PACOTE = {"usuario", "ed25519_pub", "x25519_pub", "certificado", "publicado_em"}


class Recusado(Exception):
    """Falha de verificação. `motivo` vai para a tela; `detalhe`, para o registro."""

    def __init__(self, motivo, detalhe="", verificacao=0, temporaria=False):
        super().__init__(motivo)
        self.motivo, self.detalhe = motivo, detalhe
        self.verificacao, self.temporaria = verificacao, temporaria


# --------------------------------------------------------------------------
# Utilidades
# --------------------------------------------------------------------------

def b64(dados):
    return base64.b64encode(dados).decode("ascii")


def deb64(texto, tamanho=None):
    if not isinstance(texto, str):
        raise ValueError("campo binário ausente")
    dados = base64.b64decode(texto.encode("ascii"), validate=True)
    if tamanho is not None and len(dados) != tamanho:
        raise ValueError(f"esperados {tamanho} bytes, recebidos {len(dados)}")
    return dados


def serializar(objeto):
    """JSON canônico: os dois lados precisam obter exatamente os mesmos bytes."""
    return json.dumps(objeto, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def agora_utc():
    return datetime.now(timezone.utc)


def formatar_momento(quando):
    return quando.strftime("%Y-%m-%dT%H:%M:%SZ")


def ler_momento(texto):
    return datetime.strptime(texto, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def apagar(segredo):
    """Zera um bytearray. Em Python é o melhor esforço: a biblioteca pode ter cópias."""
    for i in range(len(segredo)):
        segredo[i] = 0


def publica_bruta(chave):
    return chave.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


# --------------------------------------------------------------------------
# Cofre: chaves privadas em repouso (scrypt + AES-256-GCM)
# Formato do arquivo: sal(16) || nonce(12) || cifrado+etiqueta
# --------------------------------------------------------------------------

def _chave_da_senha(senha, sal):
    return bytearray(Scrypt(salt=sal, length=32, n=2**15, r=8, p=1).derive(senha.encode("utf-8")))


def fechar_cofre(conteudo, senha, usuario):
    sal, nonce = os.urandom(16), os.urandom(12)
    chave = _chave_da_senha(senha, sal)
    try:
        return sal + nonce + AESGCM(bytes(chave)).encrypt(nonce, serializar(conteudo), usuario.encode())
    finally:
        apagar(chave)


def abrir_cofre(arquivo, senha, usuario):
    """Arquivo ausente, senha errada e arquivo adulterado dão a MESMA mensagem."""
    if not arquivo or len(arquivo) < 16 + 12 + 16:
        arquivo = os.urandom(64)  # ainda executa o scrypt, para o tempo não denunciar a ausência
    sal, nonce, cifrado = arquivo[:16], arquivo[16:28], arquivo[28:]
    chave = _chave_da_senha(senha, sal)
    try:
        return json.loads(AESGCM(bytes(chave)).decrypt(nonce, cifrado, usuario.encode()))
    except InvalidTag:
        raise Recusado("não foi possível abrir o cofre: usuário ou senha incorretos") from None
    finally:
        apagar(chave)


# --------------------------------------------------------------------------
# Chaves do usuário
# --------------------------------------------------------------------------

@dataclass
class Chaves:
    certificado: ec.EllipticCurvePrivateKey      # P-256: mTLS e vínculo
    ed25519: ed25519.Ed25519PrivateKey           # assinatura de mensagens
    x25519: x25519.X25519PrivateKey              # troca de chaves

    @staticmethod
    def gerar():
        return Chaves(ec.generate_private_key(ec.SECP256R1()),
                      ed25519.Ed25519PrivateKey.generate(),
                      x25519.X25519PrivateKey.generate())

    def exportar(self):
        """Só é usado para gravar DENTRO do cofre cifrado."""
        nada = serialization.NoEncryption()
        raw = (serialization.Encoding.Raw, serialization.PrivateFormat.Raw, nada)
        der = (serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, nada)
        return {"certificado": b64(self.certificado.private_bytes(*der)),
                "ed25519": b64(self.ed25519.private_bytes(*raw)),
                "x25519": b64(self.x25519.private_bytes(*raw))}

    @staticmethod
    def importar(d):
        return Chaves(serialization.load_der_private_key(deb64(d["certificado"]), None),
                      ed25519.Ed25519PrivateKey.from_private_bytes(deb64(d["ed25519"])),
                      x25519.X25519PrivateKey.from_private_bytes(deb64(d["x25519"])))


def gerar_csr(chaves, usuario):
    """A assinatura do CSR é a prova de posse da chave privada."""
    nome = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, usuario)])
    return (x509.CertificateSigningRequestBuilder().subject_name(nome)
            .sign(chaves.certificado, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM))


def sha256_da_chave_publica(publica):
    return hashlib.sha256(publica.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


# --------------------------------------------------------------------------
# Infraestrutura de chaves públicas
# --------------------------------------------------------------------------

class Pki:
    """Âncora de confiança local: raiz, intermediária e LCRs publicadas pela AC."""

    def __init__(self, raiz, intermediaria, lcr_raiz, lcr_intermediaria):
        self.raiz = x509.load_pem_x509_certificate(raiz)
        self.intermediaria = x509.load_pem_x509_certificate(intermediaria)
        self.lcr_raiz = x509.load_pem_x509_crl(lcr_raiz)
        self.lcr_intermediaria = x509.load_pem_x509_crl(lcr_intermediaria)

    def impressao_da_raiz(self):
        return self.raiz.fingerprint(hashes.SHA256()).hex()

    @staticmethod
    def _emitido_por(cert, emissor):
        try:
            cert.verify_directly_issued_by(emissor)
        except (InvalidSignature, ValueError, TypeError) as e:
            raise Recusado("certificado inválido: a cadeia não leva à AC do projeto", repr(e)) from None

    @staticmethod
    def _na_validade(cert, quando):
        if not cert.not_valid_before_utc <= quando <= cert.not_valid_after_utc:
            raise Recusado("certificado fora do prazo de validade", cert.subject.rfc4514_string())

    @staticmethod
    def _exigir_ac(cert):
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        uso = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not (bc.ca and uso.key_cert_sign and uso.crl_sign):
            raise Recusado("certificado inválido: emissor não é uma AC")

    @staticmethod
    def _nao_revogado(cert, lcr, emissor, quando):
        if lcr.issuer != emissor.subject or not lcr.is_signature_valid(emissor.public_key()):
            raise Recusado("LCR inválida: assinatura não confere", temporaria=True)
        if lcr.next_update_utc is None or not lcr.last_update_utc - FUTURO_MAXIMO <= quando <= lcr.next_update_utc:
            raise Recusado("LCR vencida: peça à AC uma nova LCR", temporaria=True)
        if lcr.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
            raise Recusado("certificado revogado pela AC", f"serial {cert.serial_number:X}")

    def validar_usuario(self, pem, usuario, quando=None):
        """Cadeia, validade, LCR, propósito e nome. Devolve o certificado."""
        quando = quando or agora_utc()
        try:
            cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
            # cadeia: raiz -> intermediária -> usuário
            self._emitido_por(self.raiz, self.raiz)
            self._exigir_ac(self.raiz)
            self._emitido_por(self.intermediaria, self.raiz)
            self._exigir_ac(self.intermediaria)
            self._emitido_por(cert, self.intermediaria)
            # validade
            for c in (self.raiz, self.intermediaria, cert):
                self._na_validade(c, quando)
            # revogação
            self._nao_revogado(self.intermediaria, self.lcr_raiz, self.raiz, quando)
            self._nao_revogado(cert, self.lcr_intermediaria, self.intermediaria, quando)
            # propósito e titular
            if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise Recusado("certificado inválido: é um certificado de AC")
            if ExtendedKeyUsageOID.CLIENT_AUTH not in cert.extensions.get_extension_for_class(
                    x509.ExtendedKeyUsage).value:
                raise Recusado("certificado inválido: não é de usuário")
            nomes = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
            if nomes != [usuario]:
                raise Recusado(f"o certificado não pertence a '{usuario}'", f"CN={nomes}")
            if not isinstance(cert.public_key(), ec.EllipticCurvePublicKey):
                raise Recusado("certificado inválido: tipo de chave inesperado")
            return cert
        except Recusado:
            raise
        except (ValueError, AttributeError, x509.ExtensionNotFound) as e:
            raise Recusado("certificado malformado", repr(e)) from None


# --------------------------------------------------------------------------
# Pacote de chaves públicas
# --------------------------------------------------------------------------

@dataclass
class PublicasDe:
    usuario: str
    ed25519: ed25519.Ed25519PublicKey
    x25519: x25519.X25519PublicKey
    impressao: str


def _dados_do_pacote(pacote):
    return {k: pacote[k] for k in CAMPOS_PACOTE}


def montar_pacote(chaves, usuario, certificado_pem):
    pacote = {
        "usuario": usuario,
        "ed25519_pub": b64(publica_bruta(chaves.ed25519.public_key())),
        "x25519_pub": b64(publica_bruta(chaves.x25519.public_key())),
        "certificado": certificado_pem,
        "publicado_em": formatar_momento(agora_utc()),
    }
    dados = serializar(pacote)
    # assinatura: quem tem a Ed25519 montou o pacote.
    # vínculo: o titular do certificado reconhece essas chaves como suas.
    # Os prefixos distintos impedem que uma assinatura sirva no lugar da outra.
    pacote["assinatura"] = b64(chaves.ed25519.sign(b"mensageiro-v1|pacote|" + dados))
    pacote["vinculo"] = b64(chaves.certificado.sign(b"mensageiro-v1|vinculo|" + dados,
                                                    ec.ECDSA(hashes.SHA256())))
    return pacote


def impressao_digital(pacote):
    """SHA-256 das chaves públicas. É o valor fixado na primeira utilização."""
    try:
        return hashlib.sha256(deb64(pacote["ed25519_pub"], 32) + deb64(pacote["x25519_pub"], 32)).hexdigest()
    except (KeyError, TypeError, ValueError) as e:
        raise Recusado("pacote de chaves malformado", repr(e)) from None


def validar_pacote(pacote, usuario, pki, quando=None):
    """Confere o pacote sem confiar no servidor que o entregou."""
    if not isinstance(pacote, dict) or set(pacote) != CAMPOS_PACOTE | {"assinatura", "vinculo"}:
        raise Recusado("pacote de chaves malformado")
    if pacote["usuario"] != usuario:
        raise Recusado(f"o pacote não pertence a '{usuario}'")
    impressao = impressao_digital(pacote)
    cert = pki.validar_usuario(pacote["certificado"], usuario, quando)
    dados = serializar(_dados_do_pacote(pacote))
    ed = ed25519.Ed25519PublicKey.from_public_bytes(deb64(pacote["ed25519_pub"], 32))
    xp = x25519.X25519PublicKey.from_public_bytes(deb64(pacote["x25519_pub"], 32))
    try:
        ed.verify(deb64(pacote["assinatura"], 64), b"mensageiro-v1|pacote|" + dados)
    except (InvalidSignature, ValueError):
        raise Recusado("pacote de chaves com assinatura inválida") from None
    try:
        cert.public_key().verify(deb64(pacote["vinculo"]), b"mensageiro-v1|vinculo|" + dados,
                                 ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise Recusado("a chave Ed25519 não está vinculada ao certificado") from None
    return PublicasDe(usuario, ed, xp, impressao)


# --------------------------------------------------------------------------
# ENVIO (Etapa 5)
# --------------------------------------------------------------------------

def derivar_chave(segredo, sal, de, para):
    """HKDF-SHA256. O `info` prende a chave ao protocolo, ao remetente e ao destinatário."""
    info = f"{PROTOCOLO}|{de}|{para}".encode()
    return bytearray(HKDF(algorithm=hashes.SHA256(), length=32, salt=sal, info=info).derive(segredo))


def selar_envelope(texto, de, para, minha_ed25519, x25519_do_destinatario, quando=None):
    """Cifra e assina uma mensagem. As chaves do destinatário já foram validadas e fixadas."""
    # Passo 3 - par X25519 efêmero, exclusivo desta mensagem
    efemera = x25519.X25519PrivateKey.generate()
    # Passo 4 - Diffie-Hellman: privada efêmera x pública do destinatário
    segredo = efemera.exchange(x25519_do_destinatario)
    # Passo 5 - deriva a chave AES da mensagem
    sal = os.urandom(16)
    chave = derivar_chave(segredo, sal, de, para)
    # Passo 6 - cabeçalho: legível pelo servidor, mas autenticado
    cabecalho = {
        "versao": VERSAO, "de": de, "para": para,
        "id": os.urandom(16).hex(),
        "momento": formatar_momento(quando or agora_utc()),
        "efemera_pub": b64(publica_bruta(efemera.public_key())),
        "sal": b64(sal),
    }
    aad = serializar(cabecalho)
    # Passo 7 - AES-256-GCM com o cabeçalho como dado associado
    nonce = os.urandom(12)
    cifrado = AESGCM(bytes(chave)).encrypt(nonce, texto.encode("utf-8"), aad)
    # a chave da mensagem e a efêmera não são guardadas em lugar nenhum
    apagar(chave)
    del efemera, segredo
    # Passo 8 - assina cabeçalho || nonce || cifrado
    assinatura = minha_ed25519.sign(aad + nonce + cifrado)
    # Passo 9 - quem chama envia este JSON ao servidor
    return {"cabecalho": cabecalho, "nonce": b64(nonce), "cifrado": b64(cifrado),
            "assinatura": b64(assinatura)}


# --------------------------------------------------------------------------
# RECEBIMENTO (Etapa 6)
# --------------------------------------------------------------------------

def _ler_envelope(envelope):
    try:
        if set(envelope) != {"cabecalho", "nonce", "cifrado", "assinatura"}:
            raise ValueError("campos do envelope")
        cab = envelope["cabecalho"]
        if set(cab) != CAMPOS_CABECALHO or type(cab["versao"]) is not int or cab["versao"] != VERSAO:
            raise ValueError("campos do cabeçalho")
        if not (USUARIO.fullmatch(cab["de"]) and USUARIO.fullmatch(cab["para"])
                and re.fullmatch(r"[0-9a-f]{32}", cab["id"])):
            raise ValueError("identificadores do cabeçalho")
        ler_momento(cab["momento"])
        return (cab, deb64(cab["efemera_pub"], 32), deb64(cab["sal"], 16),
                deb64(envelope["nonce"], 12), deb64(envelope["cifrado"]), deb64(envelope["assinatura"], 64))
    except (ValueError, TypeError, KeyError, AttributeError, binascii.Error) as e:
        raise Recusado("envelope malformado", repr(e)) from None


def abrir_envelope(envelope, eu, minha_x25519, obter_remetente, ja_recebida, quando=None):
    """Executa as seis verificações, nesta ordem, e só então devolve o texto.

    obter_remetente(nome) devolve as chaves públicas validadas e fixadas do remetente;
    ja_recebida(de, id) consulta o registro local de identificadores.
    """
    quando = quando or agora_utc()
    cab, efemera_pub, sal, nonce, cifrado, assinatura = _ler_envelope(envelope)
    aad = serializar(cab)

    # 1 - o destinatário sou eu? (envelope redirecionado)
    if cab["para"] != eu:
        raise Recusado("destinatário não confere", f"para={cab['para']}", 1)
    # 2 - pacote do remetente: cadeia, validade, LCR e chave fixada
    try:
        remetente = obter_remetente(cab["de"])
    except Recusado as e:
        e.verificacao = 2
        raise
    # 3 - assinatura, ANTES de decifrar: envelope forjado não chega ao AES
    try:
        remetente.ed25519.verify(assinatura, aad + nonce + cifrado)
    except InvalidSignature:
        raise Recusado("assinatura inválida", f"de={cab['de']}", 3) from None
    # 4 - janela de tempo
    momento = ler_momento(cab["momento"])
    if momento > quando + FUTURO_MAXIMO or momento < quando - PASSADO_MAXIMO:
        raise Recusado("carimbo de tempo fora da janela aceitável", cab["momento"], 4)
    # 5 - repetição
    if ja_recebida(cab["de"], cab["id"]):
        raise Recusado("mensagem repetida", f"id={cab['id']}", 5)
    # 6 - refaz o acordo de chaves e decifra com o cabeçalho como AAD
    try:
        segredo = minha_x25519.exchange(x25519.X25519PublicKey.from_public_bytes(efemera_pub))
        chave = derivar_chave(segredo, sal, cab["de"], cab["para"])
        try:
            texto = AESGCM(bytes(chave)).decrypt(nonce, cifrado, aad).decode("utf-8")
        finally:
            apagar(chave)          # a chave derivada não sobrevive à decifragem
            del segredo
    except (InvalidTag, ValueError) as e:
        raise Recusado("mensagem adulterada: a decifragem falhou", repr(e), 6) from None
    return cab, texto
