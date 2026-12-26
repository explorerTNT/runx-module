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
/* Проверка логики списка корневых сертификатов обычным компилятором, без консоли.
   Сценарий запуска: tools/test-root-certificates.sh. */
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include "../runx_module/source/runx_root_certificates.hpp"

namespace {

    using namespace ams::runx::root_certificates;

    int failures = 0;

    void Check(bool condition, const char *what) {
        if (!condition) {
            std::printf("НЕ ПРОЙДЕНО: %s\n", what);
            failures++;
        }
    }

    /* Выдуманные сертификаты: короткая форма длины и длинная форма на два байта. */
    const uint8_t first[] = {0x30, 0x03, 0x01, 0x02, 0x03};
    const uint8_t second[] = {0x30, 0x82, 0x00, 0x05, 0x11, 0x22, 0x33, 0x44, 0x55};
    const uint8_t third[] = {0x30, 0x01, 0x7F};
    const size_t first_size = sizeof(first);
    const size_t second_size = sizeof(second);
    const size_t third_size = sizeof(third);
    const size_t list_size = first_size + second_size + third_size;
    const size_t root_size = RootCertificateDerSize;

    /* Список из трёх сертификатов, за ним заполнитель. */
    void FillList(uint8_t *buffer, size_t buffer_size) {
        std::memset(buffer, 0xEE, buffer_size);
        std::memcpy(buffer, first, first_size);
        std::memcpy(buffer + first_size, second, second_size);
        std::memcpy(buffer + first_size + second_size, third, third_size);
    }

    bool IsFiller(const uint8_t *buffer, size_t offset, size_t length) {
        for (size_t i = 0; i < length; i++) {
            if (buffer[offset + i] != 0xEE) {
                return false;
            }
        }
        return true;
    }

    void TestMeasure() {
        size_t length = 0;
        Check(MeasureCertificate(RootCertificateDer, root_size, length) && length == root_size, "длина собственного корня");
        Check(MeasureCertificate(first, first_size, length) && length == first_size, "длина в короткой форме");
        Check(MeasureCertificate(second, second_size, length) && length == second_size, "длина в длинной форме");
        Check(!MeasureCertificate(first, first_size - 1, length), "обрезанный сертификат не разбирается");
        const uint8_t not_a_certificate[] = {0x31, 0x03, 0x01, 0x02, 0x03};
        Check(!MeasureCertificate(not_a_certificate, sizeof(not_a_certificate), length), "другой тег не сертификат");
        const uint8_t indefinite[] = {0x30, 0x80, 0x00, 0x00};
        Check(!MeasureCertificate(indefinite, sizeof(indefinite), length), "бесконечная длина не разбирается");
        Check(!MeasureCertificate(second, 1, length), "один байт не сертификат");
    }

    void TestContains() {
        const uint32_t ids[] = {1, 2, 1000, ReplacedCertificateId};
        Check(ContainsId(ids, 4, ReplacedCertificateId), "идентификатор найден");
        Check(!ContainsId(ids, 3, ReplacedCertificateId), "идентификатор за пределами массива не найден");
        Check(!ContainsId(ids, 0, 1), "пустой массив");
        Check(!ContainsId(nullptr, 1, 1), "нет массива");
    }

    void TestAdjustBufferSize() {
        uint32_t size = 1000;
        Check(AdjustBufferSize(size, nullptr, 0) && size == 1000 + root_size, "размер при дописывании");
        size = 1000;
        const uint32_t stored = 365;
        Check(AdjustBufferSize(size, first, stored) && size == 1000 - stored + root_size, "размер при замене");
        size = std::numeric_limits<uint32_t>::max() - 3;
        Check(!AdjustBufferSize(size, nullptr, 0) && size == std::numeric_limits<uint32_t>::max() - 3, "переполнение оставляет размер прежним");
        Check(SizeDelta(nullptr, 0) == static_cast<ptrdiff_t>(root_size), "поправка при дописывании");
    }

    void TestAppend() {
        uint8_t buffer[1024];
        FillList(buffer, sizeof(buffer));
        uint32_t count = 3;
        Check(Augment(buffer, sizeof(buffer), count, nullptr, 0) == AugmentResult::Appended, "дописывание в конец");
        Check(count == 4, "число сертификатов выросло");
        Check(std::memcmp(buffer, first, first_size) == 0 && std::memcmp(buffer + first_size, second, second_size) == 0
            && std::memcmp(buffer + first_size + second_size, third, third_size) == 0, "прежние сертификаты на месте");
        Check(std::memcmp(buffer + list_size, RootCertificateDer, root_size) == 0, "корень записан после списка");
        Check(IsFiller(buffer, list_size + root_size, 16), "за корнем данные не тронуты");
    }

    void TestReplace() {
        uint8_t buffer[1024];
        FillList(buffer, sizeof(buffer));
        uint32_t count = 3;
        Check(Augment(buffer, sizeof(buffer), count, second, second_size) == AugmentResult::Replaced, "замена среднего сертификата");
        Check(count == 3, "число сертификатов не изменилось");
        Check(std::memcmp(buffer, first, first_size) == 0, "первый сертификат на месте");
        Check(std::memcmp(buffer + first_size, RootCertificateDer, root_size) == 0, "корень встал на место второго");
        Check(std::memcmp(buffer + first_size + root_size, third, third_size) == 0, "третий сертификат сдвинут и цел");
        Check(IsFiller(buffer, first_size + root_size + third_size, 16), "за списком данные не тронуты");

        FillList(buffer, sizeof(buffer));
        count = 3;
        Check(Augment(buffer, sizeof(buffer), count, first, first_size) == AugmentResult::Replaced, "замена первого сертификата");
        Check(std::memcmp(buffer, RootCertificateDer, root_size) == 0, "корень в начале");
        Check(std::memcmp(buffer + root_size, second, second_size) == 0, "второй сертификат сдвинут и цел");

        FillList(buffer, sizeof(buffer));
        count = 3;
        Check(Augment(buffer, sizeof(buffer), count, third, third_size) == AugmentResult::Replaced, "замена последнего сертификата");
        Check(std::memcmp(buffer + first_size + second_size, RootCertificateDer, root_size) == 0, "корень в конце списка");
    }

    void TestReplaceIntoTightBuffer() {
        /* Буфер ровно под размер, который процесс запросила бы перед списком: список минус заменяемый плюс корень. */
        uint8_t storage[1024];
        const size_t tight = list_size - second_size + root_size;
        FillList(storage, sizeof(storage));
        uint32_t count = 3;
        Check(Augment(storage, tight, count, second, second_size) == AugmentResult::Replaced, "замена в буфере точного размера");
        Check(std::memcmp(storage + first_size, RootCertificateDer, root_size) == 0, "корень на месте в точном буфере");
        Check(std::memcmp(storage + first_size + root_size, third, third_size) == 0, "хвост на месте в точном буфере");

        /* Заменяемый больше корня: список ужимается, хвост сдвигается к началу. */
        uint8_t big[500] = {0x30, 0x82, 0x01, 0xF0};
        const size_t big_size = sizeof(big);
        std::memset(storage, 0xEE, sizeof(storage));
        std::memcpy(storage, big, big_size);
        std::memcpy(storage + big_size, first, first_size);
        const size_t shrunk = first_size + root_size;
        uint8_t before[1024];
        std::memcpy(before, storage, sizeof(storage));
        count = 2;
        Check(Augment(storage, sizeof(storage), count, storage, big_size) == AugmentResult::Replaced, "замена крупного сертификата");
        Check(count == 2 && std::memcmp(storage, RootCertificateDer, root_size) == 0, "корень в начале сжатого списка");
        Check(std::memcmp(storage + root_size, first, first_size) == 0, "следующий сертификат подтянут к началу");
        Check(std::memcmp(storage + shrunk, before + shrunk, 64) == 0, "данные за концом сжатого списка не тронуты");
    }

    void TestUnchanged() {
        uint8_t buffer[1024];
        FillList(buffer, sizeof(buffer));
        uint32_t count = 3;
        Check(Augment(buffer, list_size, count, nullptr, 0) == AugmentResult::Unchanged, "нет места для дописывания");
        Check(count == 3, "число сертификатов прежнее");

        FillList(buffer, sizeof(buffer));
        count = 4;
        Check(Augment(buffer, sizeof(buffer), count, nullptr, 0) == AugmentResult::Unchanged, "лишний сертификат не разбирается");
        Check(count == 4, "число не тронуто при ошибке разбора");

        FillList(buffer, sizeof(buffer));
        count = 3;
        Check(Augment(buffer, list_size - 1, count, second, second_size) == AugmentResult::Unchanged, "список выходит за границы буфера");

        count = 0;
        Check(Augment(buffer, sizeof(buffer), count, nullptr, 0) == AugmentResult::Appended && count == 1, "пустой список получает корень");
        count = 0;
        Check(Augment(nullptr, 16, count, nullptr, 0) == AugmentResult::Unchanged, "нет буфера");
    }

}

int main() {
    TestMeasure();
    TestContains();
    TestAdjustBufferSize();
    TestAppend();
    TestReplace();
    TestReplaceIntoTightBuffer();
    TestUnchanged();
    if (failures == 0) {
        std::printf("Список корневых сертификатов: все проверки пройдены, корень %zu байт\n", RootCertificateDerSize);
        return 0;
    }
    return 1;
}
