#!/bin/bash
# Генерирует сертификат устройства для подмены при стёртом PRODINFO: архив PKCS#12 с паролем.
# Ключ создаётся из случайных чисел при каждой генерации и в репозиторий не попадает.
# Результат: data/runx_device_cert.bin и source/generated/runx_device_cert_data.cpp рядом с модулем.
# Вызывается из Makefile модуля, когда сгенерированный файл отсутствует.
set -euo pipefail

DIR="$1"
DATA_DIR="$DIR/data"
GENERATED_DIR="$DIR/source/generated"
PASSWORD="runx"

mkdir -p "$DATA_DIR" "$GENERATED_DIR"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Шифрование как у старых архивов PKCS#12: тройной DES и SHA-1, такие разбирает служба TLS консоли.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/key.pem" -out "$TMP/cert.pem" -days 36500 -subj "/CN=RunX Device" >/dev/null 2>&1
openssl pkcs12 -export -inkey "$TMP/key.pem" -in "$TMP/cert.pem" -out "$DATA_DIR/runx_device_cert.bin" \
    -passout "pass:$PASSWORD" -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 >/dev/null 2>&1

{
    echo '// Сгенерировано при сборке модуля. В репозиторий не сохраняется.'
    echo '#include "../runx_device_cert.hpp"'
    echo
    echo 'extern "C" {'
    xxd -i -n runx_device_cert "$DATA_DIR/runx_device_cert.bin" \
        | sed -e 's/^unsigned char /const unsigned char /' -e 's/^unsigned int /const unsigned int /'
    echo '}'
} > "$GENERATED_DIR/runx_device_cert_data.cpp"
