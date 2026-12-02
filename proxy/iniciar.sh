#!/bin/sh
# Gera a chave do servidor (cifrada), envia o CSR à AC, espera o certificado,
# sobe o nginx e o recarrega sempre que a AC publica uma nova LCR ou certificado.
set -eu
umask 077
CHAVE=/dados_proxy/servidor.key
CERT=/troca/cert/mensageiro.lab.pem
export SENHA_PROXY="${SENHA_PROXY:-}"

if [ -z "$SENHA_PROXY" ] || [ -z "${SEGREDO_PROXY_SERVIDOR:-}" ]; then
  echo "[proxy] sem .env (SENHA_PROXY / SEGREDO_PROXY_SERVIDOR): aguardando configuração."
  exec sleep infinity
fi

mkdir -p /run/proxy
printf '%s\n' "$SENHA_PROXY" > /run/proxy/senha
sed "s|@SEGREDO@|$SEGREDO_PROXY_SERVIDOR|" /etc/nginx/mensageiro.conf.modelo > /run/proxy/nginx.conf

if [ ! -s "$CHAVE" ]; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -aes-256-cbc -pass env:SENHA_PROXY -out "$CHAVE"
fi
openssl req -new -key "$CHAVE" -passin env:SENHA_PROXY -subj "/CN=mensageiro.lab" \
  -addext "subjectAltName=DNS:mensageiro.lab" -out /tmp/mensageiro.lab.csr
cp /tmp/mensageiro.lab.csr /troca/csr/mensageiro.lab.csr
chmod 644 /troca/csr/mensageiro.lab.csr
echo "[proxy] CSR enviado à AC."

completo() {
  for a in "$CERT" /publico/raiz.pem /publico/intermediaria.pem /publico/lcr_raiz.pem /publico/lcr_intermediaria.pem; do
    [ -s "$a" ] || return 1
  done
}
montar() {
  cat "$CERT" /publico/intermediaria.pem > /run/proxy/servidor_cadeia.pem
  cat /publico/intermediaria.pem /publico/raiz.pem > /run/proxy/ac_cadeia.pem
  cat /publico/lcr_raiz.pem /publico/lcr_intermediaria.pem > /run/proxy/lcr.pem
}
resumo() { cat "$CERT" /publico/*.pem 2>/dev/null | sha256sum; }

until completo; do sleep 1; done
anterior=$(resumo)
montar
nginx -c /run/proxy/nginx.conf -g 'daemon off;' &
NGINX=$!
echo "[proxy] nginx no ar na porta 8443 (TLS 1.3 + mTLS)."
trap 'kill -QUIT $NGINX 2>/dev/null; exit 0' TERM INT
while kill -0 $NGINX 2>/dev/null; do
  sleep 1
  atual=$(resumo)
  if [ "$atual" != "$anterior" ] && completo; then
    montar
    nginx -c /run/proxy/nginx.conf -t -q && nginx -c /run/proxy/nginx.conf -s reload \
      && echo "[proxy] certificados/LCR atualizados; nginx recarregado."
    anterior=$atual
  fi
done
exit 1
