#!/bin/sh
# Собирает source/runx_root_ca_data.cpp (массив байтов корневого сертификата RunX в DER) из файла DER.
# Использование: tools/gen-root-ca-data.sh путь/к/корню.der   Нужны программы xxd и cat.
# Корень меняется только решением владельца проекта: тем же корнём подписан сертификат сервера RunX,
# а прежний корень остаётся в сборках модуля на консолях, пока их не обновят.
set -e
DER="$1"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/runx_module/source/runx_root_ca_data.cpp"
test -s "$DER"
{
    cat <<'HEADER'
/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
/* Корневой сертификат RunX в кодировке DER: публичическая часть корня RunX Network. Закрытый ключ
   корня хранится вне репозитория у владельца проекта. Этим же корнем сервер RunX подписывает
   сертификат для имён серверов Nintendo (схема B). Файл целиком собирает сценарий
   tools/gen-root-ca-data.sh и меняется только при смене корня. */
#include <cstddef>
#include <cstdint>
#include "runx_root_certificates.hpp"

namespace ams::runx::root_certificates {

    alignas(4) const uint8_t RootCertificateDerStorage[] = {
HEADER
    xxd -i "$DER" | sed '1d; /^};$/d; /_len = /d; s/^/        /; $ s/$/,/'
    cat <<'FOOTER'
    };

    const uint8_t *const RootCertificateDer = RootCertificateDerStorage;
    const size_t RootCertificateDerSize = sizeof(RootCertificateDerStorage);

}
FOOTER
} > "$OUT"
echo "готово: $OUT ($(wc -c < "$DER" | tr -d ' ') байт DER, $(grep -c '0x' "$OUT") строк данных)"
