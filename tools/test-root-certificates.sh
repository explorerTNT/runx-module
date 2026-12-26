#!/bin/sh
# Собирает и запускает проверку логики списка корневых сертификатов обычным компилятором.
# Нужен clang++ или g++. Временные файлы лежат в каталоге для временных файлов системы.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
if command -v clang++ >/dev/null 2>&1; then
    CXX=clang++
else
    CXX=g++
fi
"$CXX" -std=c++20 -Wall -Wextra -Werror -O1 -o "$WORK/root_certificates_test" "$ROOT/tests/root_certificates_test.cpp" "$ROOT/runx_module/source/runx_root_certificates.cpp" "$ROOT/runx_module/source/runx_root_ca_data.cpp"
"$WORK/root_certificates_test"
