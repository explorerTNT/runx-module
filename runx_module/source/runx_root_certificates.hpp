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

    /* Идентификатор устаревшего корня DST Root CA X3 в хранилище консоли. Когда процесс запрашивает его
       или весь список сразу, на его место в ответе встаёт корень RunX: так же делает OpenPak в своём
       пакете загрузки. Иначе в хранилище его нет, и корень RunX дописывается новой записью. */
    constexpr uint32_t ReplacedCertificateId = 1033;

    /* Идентификатор «все сертификаты хранилища» (SslCaCertificateId_All). */
    constexpr uint32_t AllCertificatesId = 0xFFFFFFFF;

    /* Состояние доверия записи, по которому процесс добавляет сертификат в свои доверенные корни. */
    constexpr uint32_t TrustedStatus = 1;

    /* Описатель сертификата в ответе службы (SslBuiltInCertificateInfo): идентификатор, состояние,
       размер и смещение данных от начала буфера. Данные сертификатов лежат после массива описателей. */
    constexpr size_t EntrySize = 24;

    /* Как корень RunX попадает в список: на место устаревшей записи или новой записью в конец. */
    enum class Mode {
        Replace,
        Append,
    };

    /* Есть ли идентификатор среди запрошенных. */
    bool ContainsId(const uint32_t *ids, size_t id_count, uint32_t id);

    /* Просит ли процесс устаревший корень: по идентификатору или списком «все». */
    bool RequestsReplaced(const uint32_t *ids, size_t id_count);

    /* Режим для ответа: замена, только если процесс просит устаревший корень и он есть в хранилище. */
    constexpr Mode ModeFor(bool requests_replaced, bool store_has_replaced) {
        return requests_replaced && store_has_replaced ? Mode::Replace : Mode::Append;
    }

    /* Насколько растёт буфер после добавления корня. При замене запасается полный размер корня, а не
       разность с устаревшим сертификатом: точный размер последнего до ответа службы неизвестен, а лишнее
       место в буфере безвредно. Буфер никогда не уменьшается: настоящая служба сначала пишет в него
       прежний список целиком. */
    constexpr ptrdiff_t SizeDelta(Mode mode) {
        return static_cast<ptrdiff_t>(mode == Mode::Replace ? RootCertificateDerSize : EntrySize + RootCertificateDerSize);
    }

    /* Увеличивает размер буфера, который процесс запросил у службы перед списком, на размер
       добавляемого корня. Возвращает false, если результат не помещается в 32 бита: размер остаётся прежним. */
    bool AdjustBufferSize(uint32_t &buffer_size, Mode mode);

    enum class AugmentResult {
        Unchanged, /* Список не менялся: данные повреждены или не хватило места. */
        Replaced,  /* Корень встал на место устаревшей записи. */
        Appended,  /* Корень дописан новой записью в конец. */
    };

    /* Добавляет корень RunX в список сертификатов, который настоящая служба записала в буфер процесса.
       Режим говорит, на сколько буфер был увеличен при запросе размера. Рядом записей с устаревшим корнем
       нет: корень заменяет её. Иначе добавляется запись в конец массива описателей, данные списка
       сдвигаются на один описатель. */
    AugmentResult Augment(void *buffer, size_t buffer_size, uint32_t &certificates_count, Mode mode);

}
