#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Perspicio OS
#
# Falhas conhecidas nas dependências do pacote, pelo rastreador de segurança do Debian (debsecan).
#   tools/check-vulnerabilities.sh pacote.deb [versão do Debian]
# Mostra todas e termina com erro se alguma já tiver correção publicada: aí basta atualizar.
# Consulta a internet; é uma ferramenta de quem desenvolve, o PVault em si nunca se conecta.
set -eu
deb=$1
suite=${2:-trixie}
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -r "$tmp"' EXIT

python3 -I "$here/sbom.py" --packages "$deb" > "$tmp/packages"
debsecan --suite "$suite" --format summary > "$tmp/all"
debsecan --suite "$suite" --only-fixed --format summary > "$tmp/fixed"

only() { awk 'NR==FNR { wanted[$1]; next } $2 in wanted' "$tmp/packages" "$1"; }
echo "Dependências verificadas: $(wc -l < "$tmp/packages")"
echo "== Falhas conhecidas, com ou sem correção"
only "$tmp/all"
echo "== Com correção disponível no Debian $suite"
only "$tmp/fixed" | tee "$tmp/pending"
if [ -s "$tmp/pending" ]; then
    echo "Atualize os pacotes acima e compile de novo." >&2
    exit 1
fi
echo "Nenhuma."
