"""Mostra o que o servidor enxerga. Uso: python inspecionar.py [texto a procurar]"""
import json
import sqlite3
import sys
from pathlib import Path

con = sqlite3.connect("/dados/mensageiro.db")
print("Pacotes no diretório:", [u for (u,) in con.execute("SELECT usuario FROM chaves ORDER BY 1")])
linhas = con.execute("SELECT seq, de, para, recebido_em, envelope FROM envelopes ORDER BY seq").fetchall()
print(f"Envelopes armazenados: {len(linhas)}")
for seq, de, para, quando, envelope in linhas:
    print(f"\n--- envelope {seq}: {de} -> {para} em {quando} ---")
    print(json.dumps(json.loads(envelope), indent=2))
if len(sys.argv) > 1:
    texto = sys.argv[1]
    bruto = b"".join(p.read_bytes() for p in Path("/dados").iterdir() if p.is_file())
    print(f"\nProcurando '{texto}' em todos os arquivos do servidor: "
          f"{'ENCONTRADO' if texto.encode() in bruto else 'NÃO ENCONTRADO'}")
