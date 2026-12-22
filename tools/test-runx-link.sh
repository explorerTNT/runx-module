#!/bin/sh
# Собирает и запускает проверку обмена программы RunX Link с сервером обычным компилятором.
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
"$CXX" -std=c++20 -Wall -Wextra -Werror -O1 -I"$ROOT/runx-link/source" -o "$WORK/runx_link_api_test" \
    "$ROOT/tests/runx_link_api_test.cpp" "$ROOT/runx-link/source/runx_link_api.cpp"
"$WORK/runx_link_api_test"
