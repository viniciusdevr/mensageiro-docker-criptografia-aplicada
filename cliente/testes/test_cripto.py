"""Testes unitários de cripto.py (não dependem dos outros contêineres)."""
import json
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import cripto  # noqa: E402
from cripto import Recusado  # noqa: E402

AGORA = cripto.agora_utc().replace(microsecond=0)
PEM = serialization.Encoding.PEM


class AcDeTeste:
    def __init__(self):
        self.kr, self.ki = ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP256R1())
        self.raiz = self._cert("raiz", "raiz", self.kr.public_key(), self.kr, ca=True)
        self.inter = self._cert("inter", "raiz", self.ki.public_key(), self.kr, ca=True, caminho=0)

    @staticmethod
    def _nome(n):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, n)])

    def _cert(self, cn, emissor, pub, chave, ca=False, caminho=None, inicio=-1, fim=30,
              uso=ExtendedKeyUsageOID.CLIENT_AUTH):
        b = (x509.CertificateBuilder().subject_name(self._nome(cn)).issuer_name(self._nome(emissor))
             .public_key(pub).serial_number(x509.random_serial_number())
             .not_valid_before(AGORA + timedelta(days=inicio)).not_valid_after(AGORA + timedelta(days=fim))
             .add_extension(x509.BasicConstraints(ca, caminho), critical=True)
             .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), critical=True))
        if not ca:
            b = b.add_extension(x509.ExtendedKeyUsage([uso]), critical=False)
        return b.sign(chave, hashes.SHA256())

    def emitir(self, cn, chaves, **kw):
        return self._cert(cn, "inter", chaves.certificado.public_key(), self.ki, **kw).public_bytes(PEM).decode()

    def lcr(self, emissor, chave, revogados=(), vence=7):
        b = (x509.CertificateRevocationListBuilder().issuer_name(self._nome(emissor))
             .last_update(AGORA - timedelta(days=1)).next_update(AGORA + timedelta(days=vence)))
        for s in revogados:
            b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(s)
                                          .revocation_date(AGORA).build())
        return b.sign(chave, hashes.SHA256()).public_bytes(PEM)

    def pki(self, revogados=(), vence=7, chave_lcr=None):
        return cripto.Pki(self.raiz.public_bytes(PEM), self.inter.public_bytes(PEM),
                          self.lcr("raiz", self.kr), self.lcr("inter", chave_lcr or self.ki, revogados, vence))


@pytest.fixture(scope="module")
def ac():
    return AcDeTeste()


@pytest.fixture(scope="module")
def alice():
    return cripto.Chaves.gerar()


@pytest.fixture(scope="module")
def bruno():
    return cripto.Chaves.gerar()


def publicas(nome, chaves):
    return cripto.PublicasDe(nome, chaves.ed25519.public_key(), chaves.x25519.public_key(), "")


def abrir(envelope, chaves, remetente, eu="bruno", vistas=(), quando=None):
    return cripto.abrir_envelope(envelope, eu, chaves.x25519, lambda n: publicas(n, remetente),
                                 lambda de, i: (de, i) in vistas, quando)


def selar(alice, bruno, texto="olá, Bruno", **kw):
    return cripto.selar_envelope(texto, "alice", "bruno", alice.ed25519, bruno.x25519.public_key(), **kw)


def reassinar(env, chaves):
    dados = cripto.serializar(env["cabecalho"]) + cripto.deb64(env["nonce"]) + cripto.deb64(env["cifrado"])
    env["assinatura"] = cripto.b64(chaves.ed25519.sign(dados))


def virar(texto):
    d = bytearray(cripto.deb64(texto))
    d[0] ^= 1
    return cripto.b64(bytes(d))


# --- cofre ---

def test_cofre_ida_e_volta_e_ilegivel():
    arq = cripto.fechar_cofre({"segredo": "abracadabra"}, "senha-forte", "alice")
    assert cripto.abrir_cofre(arq, "senha-forte", "alice") == {"segredo": "abracadabra"}
    assert b"segredo" not in arq and b"abracadabra" not in arq and b"alice" not in arq


def test_cofre_usa_sal_e_nonce_novos():
    a, b = (cripto.fechar_cofre({}, "senha-forte", "alice") for _ in range(2))
    assert a[:16] != b[:16] and a[16:28] != b[16:28]


def test_cofre_mesma_mensagem_para_qualquer_falha():
    arq = cripto.fechar_cofre({}, "senha-forte", "alice")
    adulterado = arq[:-1] + bytes([arq[-1] ^ 1])
    motivos = set()
    for dados, senha, quem in ((arq, "errada", "alice"), (arq, "senha-forte", "bruno"),
                               (adulterado, "senha-forte", "alice"), (b"", "senha-forte", "alice")):
        with pytest.raises(Recusado) as e:
            cripto.abrir_cofre(dados, senha, quem)
        motivos.add(e.value.motivo)
    assert len(motivos) == 1


def test_chaves_exportar_importar():
    c = cripto.Chaves.gerar()
    assert cripto.Chaves.importar(c.exportar()).exportar() == c.exportar()


# --- certificados e pacotes ---

def test_pacote_valido(ac, bruno):
    p = cripto.montar_pacote(bruno, "bruno", ac.emitir("bruno", bruno))
    r = cripto.validar_pacote(json.loads(json.dumps(p)), "bruno", ac.pki())
    assert r.impressao == cripto.impressao_digital(p)


@pytest.mark.parametrize("kw, motivo", [
    ({"fim": -0.5}, "validade"), ({"inicio": 1}, "validade"),
    ({"uso": ExtendedKeyUsageOID.SERVER_AUTH}, "não é de usuário"), ({"ca": True}, "AC")])
def test_certificado_ruim(ac, bruno, kw, motivo):
    with pytest.raises(Recusado, match=motivo):
        ac.pki().validar_usuario(ac.emitir("bruno", bruno, **kw), "bruno")


def test_certificado_de_outra_pessoa(ac, bruno):
    with pytest.raises(Recusado, match="não pertence"):
        ac.pki().validar_usuario(ac.emitir("eva", bruno), "bruno")


def test_certificado_de_outra_ac(ac, bruno):
    with pytest.raises(Recusado, match="cadeia"):
        ac.pki().validar_usuario(AcDeTeste().emitir("bruno", bruno), "bruno")


def test_certificado_revogado(ac, bruno):
    pem = ac.emitir("bruno", bruno)
    serie = x509.load_pem_x509_certificate(pem.encode()).serial_number
    with pytest.raises(Recusado, match="revogado"):
        ac.pki(revogados=[serie]).validar_usuario(pem, "bruno")


def test_lcr_vencida_ou_forjada(ac, bruno):
    pem = ac.emitir("bruno", bruno)
    with pytest.raises(Recusado, match="LCR vencida"):
        ac.pki(vence=-0.5).validar_usuario(pem, "bruno")
    with pytest.raises(Recusado, match="LCR inválida"):
        ac.pki(chave_lcr=ec.generate_private_key(ec.SECP256R1())).validar_usuario(pem, "bruno")


def test_pacote_chave_trocada_sem_vinculo(ac, bruno):
    eva = cripto.Chaves.gerar()
    p = cripto.montar_pacote(eva, "bruno", ac.emitir("bruno", bruno))
    with pytest.raises(Recusado, match="vinculada"):
        cripto.validar_pacote(p, "bruno", ac.pki())


def test_pacote_adulterado(ac, bruno):
    p = cripto.montar_pacote(bruno, "bruno", ac.emitir("bruno", bruno))
    p["x25519_pub"] = virar(p["x25519_pub"])
    with pytest.raises(Recusado, match="assinatura inválida"):
        cripto.validar_pacote(p, "bruno", ac.pki())


def test_impressao_muda_com_a_chave(ac, bruno):
    nova = cripto.Chaves.gerar()
    a = cripto.montar_pacote(bruno, "bruno", ac.emitir("bruno", bruno))
    b = cripto.montar_pacote(nova, "bruno", ac.emitir("bruno", nova))
    assert cripto.impressao_digital(a) != cripto.impressao_digital(b)


# --- mensagens ---

def test_ida_e_volta(alice, bruno):
    env = json.loads(json.dumps(selar(alice, bruno)))
    cab, texto = abrir(env, bruno, alice)
    assert texto == "olá, Bruno" and cab["de"] == "alice"
    assert "Bruno" not in json.dumps(env)


def test_mesmo_texto_envelopes_diferentes(alice, bruno):
    a, b = selar(alice, bruno), selar(alice, bruno)
    for campo in ("nonce", "cifrado", "assinatura"):
        assert a[campo] != b[campo]
    for campo in ("id", "efemera_pub", "sal"):
        assert a["cabecalho"][campo] != b["cabecalho"][campo]


def test_info_da_hkdf_separa_contextos():
    k = {bytes(cripto.derivar_chave(b"s" * 32, b"t" * 16, *par))
         for par in (("alice", "bruno"), ("bruno", "alice"), ("alice", "eva"))}
    assert len(k) == 3


def recusada(motivo, verificacao, *args, **kw):
    with pytest.raises(Recusado, match=motivo) as e:
        abrir(*args, **kw)
    assert e.value.verificacao == verificacao


def test_v1_destinatario(alice, bruno):
    recusada("destinatário", 1, selar(alice, bruno), bruno, alice, eu="eva")


def test_v2_remetente_invalido(alice, bruno):
    def falha(_):
        raise Recusado("certificado revogado pela AC")
    with pytest.raises(Recusado, match="revogado") as e:
        cripto.abrir_envelope(selar(alice, bruno), "bruno", bruno.x25519, falha, lambda *_: False)
    assert e.value.verificacao == 2


@pytest.mark.parametrize("campo", ["nonce", "cifrado", "assinatura"])
def test_v3_um_byte_alterado(alice, bruno, campo):
    env = selar(alice, bruno)
    env[campo] = virar(env[campo])
    recusada("assinatura inválida", 3, env, bruno, alice)


def test_v3_cabecalho_alterado(alice, bruno):
    env = selar(alice, bruno)
    env["cabecalho"]["momento"] = cripto.formatar_momento(AGORA - timedelta(hours=1))
    recusada("assinatura inválida", 3, env, bruno, alice)


def test_v3_assinada_por_outra_pessoa(alice, bruno):
    env = selar(alice, bruno)
    reassinar(env, cripto.Chaves.gerar())
    recusada("assinatura inválida", 3, env, bruno, alice)


@pytest.mark.parametrize("desvio, aceita", [
    (timedelta(minutes=4), True), (timedelta(minutes=6), False),
    (timedelta(days=-6), True), (timedelta(days=-8), False)])
def test_v4_janela_de_tempo(alice, bruno, desvio, aceita):
    env = selar(alice, bruno, quando=AGORA + desvio)
    if aceita:
        assert abrir(env, bruno, alice, quando=AGORA)[1]
    else:
        recusada("carimbo de tempo", 4, env, bruno, alice, quando=AGORA)


def test_v5_repetida(alice, bruno):
    env = selar(alice, bruno)
    recusada("repetida", 5, env, bruno, alice, vistas={("alice", env["cabecalho"]["id"])})


def test_v6_gcm_protege_cifrado_mesmo_com_assinatura_valida(alice, bruno):
    env = selar(alice, bruno)
    env["cifrado"] = virar(env["cifrado"])
    reassinar(env, alice)
    recusada("decifragem falhou", 6, env, bruno, alice)


def test_v6_gcm_protege_cabecalho_aad(alice, bruno):
    env = selar(alice, bruno)
    env["cabecalho"]["id"] = "0" * 32
    reassinar(env, alice)
    recusada("decifragem falhou", 6, env, bruno, alice)


def test_v6_chave_efemera_degenerada(alice, bruno):
    env = selar(alice, bruno)
    env["cabecalho"]["efemera_pub"] = cripto.b64(bytes(32))
    reassinar(env, alice)
    recusada("decifragem falhou", 6, env, bruno, alice)


def test_eva_nao_decifra(alice, bruno):
    recusada("decifragem falhou", 6, selar(alice, bruno), cripto.Chaves.gerar(), alice)


@pytest.mark.parametrize("estragar", [
    lambda e: e.pop("nonce"), lambda e: e.update(extra=1), lambda e: e.update(nonce="@@"),
    lambda e: e["cabecalho"].pop("sal"), lambda e: e["cabecalho"].update(de="alice|x"),
    lambda e: e["cabecalho"].update(versao=True), lambda e: e.update(cabecalho=None)])
def test_envelope_malformado(alice, bruno, estragar):
    env = selar(alice, bruno)
    estragar(env)
    recusada("malformado", 0, env, bruno, alice)
