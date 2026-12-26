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
#pragma once
#include <cstddef>
#include <cstdint>

namespace ams::runx::root_certificates {

    /* Корневой сертификат RunX в кодировке DER: публичическая часть корня RunX Network. */
    extern const uint8_t *const RootCertificateDer;
    extern const size_t RootCertificateDerSize;

    /* Идентификатор устаревшего корня DST Root CA X3 в хранилище консоли. Когда процесс запрашивает его,
       на его место в ответе встаёт корень RunX: так же делает и OpenPak в своём пакете загрузки. */
    constexpr uint32_t ReplacedCertificateId = 1033;

    /* Верхняя граница размера одного сертификата в хранилище консоли: под заменяемый отведено столько. */
    constexpr size_t MaxStoredCertificateSize = 2048;

    enum class AugmentResult {
        Unchanged, /* Список не менялся: данные повреждены или не хватило места. */
        Appended,  /* Корень дописан в конец списка. */
        Replaced,  /* Корень встал на место устаревшего сертификата. */
    };

    /* Есть ли идентификатор среди запрошенных. */
    bool ContainsId(const uint32_t *ids, size_t id_count, uint32_t id);

    /* Насколько меняется размер списка после добавления корня. */
    ptrdiff_t SizeDelta(const void *replaced, size_t replaced_size);

    /* Увеличивает размер буфера, который процесс запросил у службы перед списком, на размер
       добавляемого корня. Возвращает false, если результат не помещается в 32 бита: размер остаётся прежним. */
    bool AdjustBufferSize(uint32_t &buffer_size, const void *replaced, size_t replaced_size);

    /* Дописывает корень RunX в список сертификатов, который настоящая служба записала в буфер процесса:
       заменяет устаревший сертификат, если он есть в списке, иначе дописывает в конец. Число сертификатов
       растёт только при дописывании. */
    AugmentResult Augment(void *buffer, size_t buffer_size, uint32_t &certificates_count, const void *replaced, size_t replaced_size);

    /* Длина сертификата в кодировке DER от начала буфера. Возвращает false, если данные не выглядят
       сертификатом или выходят за границы буфера. */
    bool MeasureCertificate(const void *certificate, size_t remaining, size_t &length);

}
