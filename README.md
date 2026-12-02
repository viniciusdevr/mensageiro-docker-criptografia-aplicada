# Mensageiro Seguro com Docker

Projeto final de Criptografia Aplicada — PUC Goiás, Escola Politécnica
**Vinícius Rodrigues Gonçalves Ferreira — matrícula 20241002802820**

Mensageiro em que as mensagens são cifradas de ponta a ponta e assinadas. O servidor só é
alcançável por HTTPS (TLS 1.3) com certificado de cliente (mTLS), emitido por uma AC própria.

## Testar tudo com dois comandos

Requisitos: Docker com Compose v2 e bash (no Windows, o Git Bash).

```bash
docker compose up -d --build
./testar.sh            # no Windows também: testar.cmd
```

O `testar.sh` cria o `.env` com segredos aleatórios, se não existir, **apaga os volumes deste
projeto**, recria a AC, registra Alice, Bruno e Eva, troca mensagens, executa todos os ataques e os
testes unitários. Leva cerca de um minuto e termina com o total de testes aprovados.
Se o arquivo perder a permissão de execução (por exemplo, em um `.zip`), use `bash testar.sh`.

## Usar passo a passo

```bash
./gerar_env.sh                                    # segredos de serviço (fora do Git)
docker compose up -d --build

# AC (as senhas são digitadas; a da raiz não fica em arquivo nenhum)
docker compose exec ac criar_raiz
docker compose exec ac criar_intermediaria
docker compose exec ac emitir servidor            # CSR gerado pelo proxy

# Cada usuário: chaves no cliente -> CSR -> certificado -> publicação
docker compose exec -u alice cliente python mensageiro.py registrar alice
docker compose exec ac emitir usuario alice
docker compose exec -u alice cliente python mensageiro.py publicar
# (repetir para bruno e eva)

# Mensagens
docker compose exec -u alice cliente python mensageiro.py enviar bruno "Olá"
docker compose exec servidor python inspecionar.py "Olá"   # o que o servidor enxerga
docker compose exec -u bruno cliente python mensageiro.py receber

# Ataques (bancada: roda como root para simular o servidor invadido)
docker compose exec cliente python mensageiro.py atacar todos --pausa
docker compose exec cliente python mensageiro.py atacar repetir

# Revogação
docker compose exec ac listar
docker compose exec ac revogar <número de série>
docker compose exec cliente python mensageiro.py atacar revogado
```

Outros comandos do cliente: `diretorio`, `conectar`, `historico`, `confiar <usuário>` e `exportar-tls`
(este último só para testar com `curl`: grava em memória, com a chave cifrada pela senha do cofre).
No Git Bash, execute antes `export MSYS_NO_PATHCONV=1`.

## Organização

| Pasta | Conteúdo |
|---|---|
| `ac/` | AC raiz e intermediária em OpenSSL: `criar_raiz`, `criar_intermediaria`, `emitir`, `revogar`, `gerar_lcr`, `listar` |
| `proxy/` | nginx: TLS 1.3, mTLS e LCR. Recarrega sozinho (até 1 s) quando a AC publica nova LCR |
| `servidor/` | API em Flask e banco SQLite; `inspecionar.py` mostra o que está armazenado |
| `cliente/` | `mensageiro.py` (comandos), `cripto.py` (criptografia), `rede.py` (mTLS), `ataques.py` (Eva), `testes/` |

Volumes: `dados_ac`, `dados_proxy`, `dados_servidor`, `dados_alice`, `dados_bruno`, `dados_eva`,
`publico` (certificados das ACs e LCRs) e `troca` (entram CSRs, saem certificados).

## Justificativas da Etapa 5

**Por que a chave X25519 é efêmera, e não a mesma em todas as mensagens?**
Cada mensagem tem um segredo Diffie-Hellman próprio, logo uma chave AES própria. Se a chave de uma
mensagem vazar, as demais continuam protegidas. Além disso, o remetente descarta a chave efêmera:
depois do envio, nem quem roubar todas as chaves de Alice consegue abrir o que ela enviou. Com um
par fixo, o segredo entre Alice e Bruno seria sempre o mesmo.

**Por que o cabeçalho entra como AAD, e não é cifrado?**
O servidor precisa ler remetente e destinatário para autorizar e entregar, e Bruno precisa da chave
efêmera e do sal *antes* de ter a chave para decifrar. O cabeçalho tem de ser legível, mas não pode ser
alterável. Como AAD, ele é autenticado junto com o texto: mudar um byte faz a decifragem falhar.

**Por que se assina o texto cifrado, e não o texto claro?**
Para verificar antes de decifrar. Um envelope forjado é recusado sem que a chave privada de Bruno seja
usada, e os erros de decifragem não servem de oráculo a um atacante. A assinatura cobre também o
cabeçalho e o nonce, então prende remetente, destinatário, identificador e horário ao conteúdo.

**Por que o remetente e o destinatário entram no `info` da HKDF?**
Para separar contextos. A chave derivada só vale para o protocolo `mensageiro-v1`, daquele remetente
para aquele destinatário. Um mesmo segredo usado em outro par, ou no sentido contrário, gera outra
chave, o que impede reaproveitar um cifrado em outra conversa.

## Outras decisões

- **Ordem das verificações no recebimento** (`cripto.abrir_envelope`): destinatário, pacote do
  remetente, assinatura, tempo, repetição e, só então, decifragem.
- **Vínculo da Ed25519 ao certificado**: o pacote é assinado duas vezes, com a Ed25519 e com a chave
  P-256 do certificado, com prefixos diferentes para que uma assinatura não sirva no lugar da outra.
- **Cofre** (`cofre.bin`): `sal(16) || nonce(12) || AES-256-GCM`, chave por scrypt (n=2^15, r=8, p=1) e
  usuário como AAD. Guarda as chaves privadas, as chaves fixadas, os identificadores recebidos e o
  histórico. Arquivo ausente, senha errada e arquivo adulterado produzem a mesma mensagem.
- **mTLS sem gravar a chave em claro**: a chave do certificado só passa por um arquivo anônimo em
  memória (`memfd`) para ser carregada pela biblioteca TLS.
- **Segredo entre proxy e servidor**: cliente e servidor estão na mesma rede Docker. Sem isso, qualquer
  contêiner poderia falar direto com o servidor e forjar os cabeçalhos de identidade.
- **Retomada de sessão TLS desligada**: toda conexão refaz a conferência contra a LCR.
- **Emissão**: a AC ignora as extensões pedidas no CSR (`copy_extensions = none`) e impõe as suas. O
  `openssl req -verify` do OpenSSL 3.0 devolve código 0 mesmo quando a assinatura não confere; por isso
  o `emitir` exige o texto `verify OK`.
- **Recusas temporárias** (LCR vencida, chave trocada ainda não confirmada) ficam no servidor, para não
  perder mensagens legítimas. As recusas definitivas são descartadas. Tudo vai para `registro.log`.

## Limitações conhecidas

- **Metadados**: o servidor e o proxy veem quem fala com quem, quando e o tamanho aproximado.
- **Sigilo futuro parcial**: o destinatário usa uma X25519 de longa duração. Quem capturar os envelopes
  e depois obtiver essa chave de Bruno consegue abri-los. Evitar isso exigiria um ratchet (seção 18).
- **Confiança no primeiro uso**: antes da primeira fixação, a defesa contra troca de chave é o
  certificado. Uma AC desonesta poderia emitir um certificado falso para Bruno.
- **Disponibilidade**: um servidor comprometido não lê nem forja, mas pode atrasar ou apagar envelopes.
- **Memória em Python**: a chave derivada é zerada, mas a biblioteca pode manter cópias até a coleta.
- **Laboratório**: os três usuários dividem um contêiner, separados por usuário Unix (pastas `0700`) e
  volumes. A chave da raiz, embora cifrada e sem uso rotineiro, fica no volume da AC; em produção
  ficaria desconectada.
- **`/invasao/servidor`**: o volume do servidor é montado no cliente apenas para os ataques e só é
  acessível ao root do contêiner.
