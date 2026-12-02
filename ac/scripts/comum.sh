# Funções compartilhadas pelos scripts da AC (incluído com ".").
set -euo pipefail
umask 077
export EMAIL_SAN="${EMAIL_SAN:-ninguem@cerradosaude.lab}"
CNF_RAIZ=/etc/ac/raiz.cnf
CNF_INTER=/etc/ac/intermediaria.cnf

erro() { echo "RECUSADO: $*" >&2; exit 1; }

# pedir_senha VARIAVEL "descrição" [confirmar]: usa o ambiente ou pergunta no terminal.
pedir_senha() {
  local var=$1 descricao=$2 a b
  if [ -z "${!var:-}" ]; then
    [ -t 0 ] || erro "defina $var ou use um terminal interativo"
    read -rsp "Senha da $descricao: " a; echo
    if [ "${3:-}" = confirmar ]; then
      read -rsp "Repita a senha: " b; echo
      [ "$a" = "$b" ] || erro "as senhas não conferem"
    fi
    printf -v "$var" '%s' "$a"
  fi
  local valor="${!var}"
  [ "${#valor}" -ge 8 ] || erro "a senha da $descricao precisa de ao menos 8 caracteres"
  export "${var?}"
}

# publicar ARQUIVO NOME: copia para o volume público de forma atômica e legível por todos.
publicar() {
  cp "$1" "/publico/.$2.novo"; chmod 644 "/publico/.$2.novo"; mv -f "/publico/.$2.novo" "/publico/$2"
}

iniciar_base() {
  mkdir -p "$1/emitidos"; : > "$1/index.txt"; echo 1000 > "$1/crlnumber"
}
