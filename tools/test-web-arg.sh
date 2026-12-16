#!/bin/sh
# Собирает и запускает проверку разборщика аргументов запуска веб-апплета обычным компилятором.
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
"$CXX" -std=c++20 -Wall -Wextra -Werror -O1 -o "$WORK/web_arg_test" "$ROOT/tests/web_arg_test.cpp"
"$WORK/web_arg_test"
