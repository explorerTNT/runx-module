/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License, version 2, as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#pragma once
#include <stratosphere.hpp>

/* Сгенерированный при сборке сертификат устройства в формате PKCS#12. Ключ создаётся сборкой
   из случайных чисел и в репозиторий не попадает. Массив определяет файл
   source/generated/runx_device_cert_data.cpp, который создаёт tools/gen-device-cert.sh. */
extern "C" {
extern const unsigned char runx_device_cert[];
extern const unsigned int runx_device_cert_len;
}

namespace ams::runx::device_cert {

    /* Пароль архива с сертификатом. Не секрет: сервер RunX клиентский сертификат не запрашивает. */
    constexpr const char *Password = "runx";
    constexpr size_t PasswordSize = sizeof("runx") - 1;

    /* Включает подмену пустого сертификата устройства. Значение читается один раз при запуске модуля. */
    void SetFallbackEnabled(bool enabled);

    bool IsFallbackEnabled();

    /* Блоб считается пустым, если он короче любого настоящего сертификата или состоит только из нулей. */
    bool IsBlank(const void *certificate, size_t size);

    /* Подмена этого блоба: включена флагом, а блоб пуст. */
    bool ShouldSubstituteBlank(const void *certificate, size_t size);

    const void *Certificate();

    size_t CertificateSize();

}
