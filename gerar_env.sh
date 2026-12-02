#!/usr/bin/env bash
# Cria o arquivo .env com segredos aleatórios (não sobrescreve um existente).
set -euo pipefail
cd "$(dirname "$0")"
[ -f .env ] && { echo ".env já existe; mantido."; exit 0; }
aleatorio() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
umask 077
cat > .env <<EOF
SENHA_AC_INTERMEDIARIA=$(aleatorio)
SENHA_PROXY=$(aleatorio)
SEGREDO_PROXY_SERVIDOR=$(aleatorio)
EOF
echo ".env criado com segredos aleatórios."
