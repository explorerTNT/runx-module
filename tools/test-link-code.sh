#!/bin/sh
# Собирает и запускает проверку разбора файла кода привязки обычным компилятором.
# Нужен clang++ или g++. Временные файлы лежат во временном каталоге системы.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
if command -v clang++ >/dev/null 2>&1; then
    CXX=clang++
else
    CXX=g++
fi
"$CXX" -std=c++20 -Wall -Wextra -Werror -O1 -I"$ROOT/runx_module" -o "$WORK/link_code_test" "$ROOT/tests/link_code_test.cpp"
"$WORK/link_code_test"
