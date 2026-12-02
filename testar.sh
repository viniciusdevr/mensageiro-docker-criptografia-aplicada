#!/usr/bin/env bash
# Teste completo do sistema (Etapa 8).
# ATENÇÃO: recria tudo do zero; os volumes DESTE projeto são apagados.
set -uo pipefail
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1          # Git Bash no Windows: não converter caminhos /...

OKS=0; FALHAS=0
aleatoria() { head -c 12 /dev/urandom | od -An -tx1 | tr -d " \n"; }
SENHA_AC_RAIZ=$(aleatoria); SENHA_ALICE=$(aleatoria); SENHA_BRUNO=$(aleatoria); SENHA_EVA=$(aleatoria)

titulo() { printf "\n== %s\n" "$*"; }
ok()     { OKS=$((OKS+1));       printf "  OK      %s\n" "$1"; }
falhou() { FALHAS=$((FALHAS+1)); printf "  FALHOU  %s\n" "$1"; [ -n "${2:-}" ] && printf "%s\n" "$2" | sed "s/^/            /"; return 0; }

# passa DESCRICAO comando...      -> o comando deve terminar com sucesso
# recusa DESCRICAO REGEX comando...-> o comando deve falhar e a saída casar com REGEX
# mostra DESCRICAO REGEX comando...-> o comando deve ter sucesso e a saída casar com REGEX
SAIDA=""
passa()  { local d=$1; shift; if SAIDA=$("$@" 2>&1 </dev/null); then ok "$d"; else falhou "$d" "$SAIDA"; fi; }
recusa() { local d=$1 r=$2; shift 2
           if SAIDA=$("$@" 2>&1 </dev/null); then falhou "$d (foi aceito)" "$SAIDA"
           elif grep -Eq "$r" <<<"$SAIDA"; then ok "$d"; else falhou "$d (outro motivo)" "$SAIDA"; fi; }
mostra() { local d=$1 r=$2; shift 2
           if SAIDA=$("$@" 2>&1 </dev/null) && grep -Eq "$r" <<<"$SAIDA"; then ok "$d"; else falhou "$d" "$SAIDA"; fi; }

ac()      { docker compose exec -T ac "$@"; }
cliente() { docker compose exec -T cliente "$@"; }
como()    { # como USUARIO comando do mensageiro...
  local u=$1 var=SENHA_${1^^}; shift
  docker compose exec -T -u "$u" -e MENSAGEIRO_SENHA="${!var}" cliente python mensageiro.py "$@"; }
como_sh() { local u=$1; shift; docker compose exec -T -u "$u" cliente sh -c "$1"; }
atacar()  { docker compose exec -T -e SENHA_ALICE="$SENHA_ALICE" -e SENHA_BRUNO="$SENHA_BRUNO" \
              -e SENHA_EVA="$SENHA_EVA" cliente python mensageiro.py atacar "$1"; }
curl_de() { # código HTTP obtido por um usuário com o próprio certificado
  local u=$1 var=SENHA_${1^^}
  docker compose exec -T -u "$u" cliente curl -s -o /dev/null -w "%{http_code}" --cacert /publico/raiz.pem \
    --cert "/dev/shm/tls-$u/cert.pem" --key "/dev/shm/tls-$u/chave.pem" --pass "${!var}" https://mensageiro.lab:8443/eu; }
esperar() { # esperar "o quê" comando... (até 60 s)
  local o=$1 i; shift
  for i in $(seq 1 60); do "$@" >/dev/null 2>&1 </dev/null && return 0; sleep 1; done
  echo "Tempo esgotado esperando: $o"; docker compose logs --tail 20; exit 1; }
proxy_no_ar() { [ "$(cliente curl -s -o /dev/null -w "%{http_code}" --cacert /publico/raiz.pem https://mensageiro.lab:8443/)" = 400 ]; }
servidor_no_ar() { cliente curl -sf http://servidor:5000/saude; }
tls() { cliente sh -c "openssl s_client -connect mensageiro.lab:8443 -servername mensageiro.lab -CAfile /publico/raiz.pem $1 </dev/null 2>&1"; }

titulo "Preparação: ambiente recriado do zero"
bash ./gerar_env.sh
docker compose down -v --remove-orphans >/dev/null 2>&1
docker compose up -d >/dev/null 2>&1 || docker compose up -d --build || exit 1
esperar "servidor" servidor_no_ar

titulo "Etapa 1 - ambiente Docker"
emexec=$(docker compose ps --services --status running | sort | tr "\n" " ")
[ "$emexec" = "ac cliente proxy servidor " ] && ok "os quatro serviços estão em execução" || falhou "serviços em execução: $emexec"
mostra "o cliente alcança o servidor pelo nome na rede interna" "ok" cliente curl -s http://servidor:5000/saude
portas=$(docker inspect -f '{{len .HostConfig.PortBindings}}' "$(docker compose ps -q servidor)")
[ "$portas" = 0 ] && ok "o servidor não publica porta no hospedeiro" || falhou "o servidor publica $portas porta(s)"
mostra "somente o proxy publica a porta 8443" ":8443" docker compose port proxy 8443

titulo "Etapa 2 - infraestrutura de chaves públicas"
passa "AC raiz criada" docker compose exec -T -e SENHA_AC_RAIZ="$SENHA_AC_RAIZ" ac criar_raiz
passa "AC intermediária criada pela raiz" docker compose exec -T -e SENHA_AC_RAIZ="$SENHA_AC_RAIZ" ac criar_intermediaria
mostra "raiz: P-384, CN com a matrícula" "secp384r1" ac openssl x509 -in /publico/raiz.pem -noout -text
grep -q "AC Raiz Mensageiro 20241002802820" <<<"$SAIDA" && ok "nome comum da raiz" || falhou "nome comum da raiz"
mostra "intermediária: P-256, pathlen:0" "pathlen:0" ac openssl x509 -in /publico/intermediaria.pem -noout -text
recusa "a senha da intermediária não abre a chave da raiz" "Error|unable|error" ac openssl pkey -in /ac/raiz/raiz.key -passin env:SENHA_AC_INTERMEDIARIA -noout
mostra "a senha da raiz não fica no contêiner da AC" "^0$" ac sh -c "env | grep -c SENHA_AC_RAIZ || true"
esperar "CSR do proxy" ac test -r /troca/csr/mensageiro.lab.csr
passa "certificado do servidor emitido a partir do CSR" ac emitir servidor
for u in alice bruno eva; do
  passa "registro de $u (chaves geradas no cliente)" como $u registrar $u
  passa "certificado de $u emitido pela intermediária" ac emitir usuario $u
done
for c in mensageiro.lab alice bruno eva; do
  mostra "openssl verify: $c" "OK" ac openssl verify -CAfile /publico/raiz.pem -untrusted /publico/intermediaria.pem /troca/cert/$c.pem
done
mostra "certificado de alice: clientAuth" "TLS Web Client Authentication" ac openssl x509 -in /troca/cert/alice.pem -noout -text
grep -q "email:alice@" <<<"$SAIDA" && ok "certificado de alice: e-mail no SAN" || falhou "e-mail no SAN"
mostra "certificado do servidor: serverAuth" "TLS Web Server Authentication" ac openssl x509 -in /troca/cert/mensageiro.lab.pem -noout -text
grep -q "DNS:mensageiro.lab" <<<"$SAIDA" && ok "certificado do servidor: DNS no SAN" || falhou "DNS no SAN"
cliente sh -c '
  cd /tmp && openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -keyout k.tmp -subj /CN=mallory -out bom.csr
  openssl req -in bom.csr -outform DER | python -c "import sys; d=bytearray(sys.stdin.buffer.read()); d[-1]^=1; sys.stdout.buffer.write(d)" \
    | openssl req -inform DER -out /troca/csr/adulterado.csr
  openssl req -new -key k.tmp -subj /CN=mallory -addext basicConstraints=critical,CA:TRUE -out /troca/csr/quero-ser-ac.csr
  rm -f k.tmp bom.csr; chmod 644 /troca/csr/*.csr' >/dev/null 2>&1 </dev/null
recusa "CSR adulterado é recusado (prova de posse)" "prova de posse" ac emitir usuario mallory /troca/csr/adulterado.csr
recusa "CSR que pede CA:TRUE é recusado" "CA:TRUE" ac emitir usuario mallory /troca/csr/quero-ser-ac.csr
recusa "CSR de eva não vira certificado de bruno" "difere do autorizado" ac emitir usuario bruno /troca/csr/eva.csr
mostra "chave da raiz cifrada em disco" "ENCRYPTED" ac head -1 /ac/raiz/raiz.key
mostra "chave da intermediária cifrada em disco" "ENCRYPTED" ac head -1 /ac/intermediaria/intermediaria.key
mostra "chave do servidor cifrada em disco" "ENCRYPTED" docker compose exec -T proxy head -1 /dados_proxy/servidor.key

titulo "Etapa 3 - HTTPS com TLS 1.3 e mTLS"
esperar "proxy" proxy_no_ar
mostra "sem certificado de cliente: HTTP 400" "^400$" cliente curl -s -o /dev/null -w "%{http_code}" --cacert /publico/raiz.pem https://mensageiro.lab:8443/
passa "alice exporta o certificado para o teste (memória)" como alice exportar-tls
mostra "com o certificado de alice: HTTP 200" "^200$" curl_de alice
passa "arquivos temporários de alice apagados" como alice exportar-tls --apagar
mostra "o servidor identifica alice pelo certificado" "TLSv1.3.*" como alice conectar
grep -q "'usuario': 'alice'" <<<"$SAIDA" && ok "identidade repassada pelo proxy" || falhou "identidade repassada" "$SAIDA"
mostra "cadeia com três níveis até a raiz do projeto" "depth=2.*AC Raiz Mensageiro" tls -tls1_3
recusa "TLS 1.2 é recusado" "alert|error" cliente sh -c "openssl s_client -connect mensageiro.lab:8443 -tls1_2 </dev/null"
recusa "quem não confia na AC do projeto não aceita o servidor" "60|certificate" cliente curl -sS https://mensageiro.lab:8443/
mostra "direto no servidor, sem o proxy: HTTP 403" "^403$" cliente curl -s -o /dev/null -w "%{http_code}" -H "X-SSL-Client-Verify: SUCCESS" -H "X-SSL-Client-DN: CN=alice" http://servidor:5000/mensagens

titulo "Etapa 4 - chaves dos usuários"
for u in alice bruno eva; do passa "$u publica o pacote de chaves" como $u publicar; done
mostra "o diretório lista os usuários" "alice" como alice diretorio
grep -q bruno <<<"$SAIDA" && ok "o diretório lista bruno" || falhou "o diretório lista bruno"
passa "o arquivo de chaves não tem trecho legível" cliente python -c "
d=open('/dados/alice/cofre.bin','rb').read()
assert len(d)>100 and not any(t in d for t in (b'alice',b'chaves',b'ed25519',b'x25519',b'certificado',b'PRIVATE',b'{'+b'\"'))"
recusa "senha incorreta é recusada" "usuário ou senha incorretos" docker compose exec -T -u alice -e MENSAGEIRO_SENHA=senha-errada cliente python mensageiro.py diretorio
errada=$SAIDA
docker compose exec -T -u alice cliente mv /dados/alice/cofre.bin /dados/alice/guardado </dev/null
recusa "arquivo ausente é recusado" "usuário ou senha incorretos" docker compose exec -T -u alice -e MENSAGEIRO_SENHA=senha-errada cliente python mensageiro.py diretorio
docker compose exec -T -u alice cliente mv /dados/alice/guardado /dados/alice/cofre.bin </dev/null
[ "$errada" = "$SAIDA" ] && ok "a mensagem não revela se o arquivo existe" || falhou "mensagens diferentes"
recusa "eva não lê a pasta de alice" "Permission denied" como_sh eva "cat /dados/alice/cofre.bin"
recusa "eva não alcança o volume do servidor" "Permission denied" como_sh eva "ls /invasao/servidor"

titulo "Etapas 5 e 6 - envio e recebimento"
SEGREDO="Laudo-sigiloso-$(aleatoria)"
passa "alice envia a bruno" como alice enviar bruno "$SEGREDO"
passa "alice envia o mesmo texto outra vez" como alice enviar bruno "$SEGREDO"
mostra "o texto não aparece no servidor" "NÃO ENCONTRADO" docker compose exec -T servidor python inspecionar.py "$SEGREDO"
campos=$(grep -E '"(cifrado|nonce|efemera_pub|sal|assinatura|id)"' <<<"$SAIDA" | tr -d " ,")
[ "$(wc -l <<<"$campos")" -eq 12 ] && [ -z "$(sort <<<"$campos" | uniq -d)" ] && ok "mesmo texto, envelopes completamente diferentes" || falhou "campos repetidos entre envelopes"
mostra "bruno recebe e lê" "\[OK\].*$SEGREDO" como bruno receber
passa "bruno responde" como bruno enviar alice "Recebido-$SEGREDO"
mostra "alice lê a resposta" "\[OK\].*Recebido-$SEGREDO" como alice receber
mostra "o servidor remove os envelopes entregues" "armazenados: 0" docker compose exec -T servidor python inspecionar.py
mostra "o histórico fica no cofre cifrado" "$SEGREDO" como bruno historico
passa "o texto não aparece em claro no disco de bruno" cliente sh -c "! grep -rq '$SEGREDO' /dados/bruno"

titulo "Etapa 7 - ataques de Eva"
for c in sem-certificado ac-falsa publicar-como-bruno ler-servidor adulterar redirecionar repetir falsificar trocar-chave; do
  mostra "ataque $c bloqueado" "^\[ataque $c\] BLOQUEADO" atacar $c
done
como bruno receber >/dev/null 2>&1 </dev/null
passa "eva, ainda ativa, envia a bruno" como eva enviar bruno "mensagem anterior ao desligamento"
SERIE=$(ac openssl x509 -in /troca/cert/eva.pem -noout -serial </dev/null | tr -d "\r" | cut -d= -f2)
passa "a AC revoga o certificado de eva e gera nova LCR" ac revogar "$SERIE"
mostra "o número de série de eva está na LCR" "$SERIE" ac openssl crl -in /publico/lcr_intermediaria.pem -noout -text
for i in $(seq 1 15); do atacar revogado 2>/dev/null </dev/null | grep -q "] BLOQUEADO" && break; sleep 1; done
mostra "ataque revogado bloqueado" "^\[ataque revogado\] BLOQUEADO" atacar revogado
mostra "bruno recusa mensagem de certificado revogado" "RECUSADA.*revogado" como bruno receber
recusa "alice não envia a quem foi revogado" "revogado" como alice enviar eva "nao deve sair"
passa "alice e bruno continuam funcionando" como alice enviar bruno "ainda funciona"
mostra "bruno recebe depois da revogação" "\[OK\].*ainda funciona" como bruno receber

titulo "Testes unitários de cripto.py"
mostra "pytest" "passed" cliente python -m pytest -q -p no:cacheprovider testes
printf "          %s\n" "$(tail -1 <<<"$SAIDA")"

printf "\n========================================\n"
printf "Total: %d de %d testes aprovados.\n" "$OKS" "$((OKS+FALHAS))"
[ "$FALHAS" -eq 0 ]
