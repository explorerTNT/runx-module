#!/bin/sh
# Собирает и запускает превью экранов RunX Link обычным компилятором: картинка каждого экрана лежит
# во временном каталоге. Нужен clang++ или g++.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
if command -v clang++ >/dev/null 2>&1; then
    CXX=clang++
else
    CXX=g++
fi
"$CXX" -std=c++20 -Wall -Wextra -Werror -O1 -I"$ROOT/runx-link/source" -o "$WORK/preview" \
    "$ROOT/tools/runx-link-preview.cpp" "$ROOT/runx-link/source/ui_font.cpp" "$ROOT/runx-link/source/ui_views.cpp" "$ROOT/runx-link/source/stb_truetype_impl.cpp"
"$WORK/preview" "$ROOT/runx-link/romfs/font" "$WORK"
echo "превью собрано и отрисовано без ошибок"
