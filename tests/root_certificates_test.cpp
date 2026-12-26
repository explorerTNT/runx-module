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
   Формат ответа службы: массив описателей по 24 байта (идентификатор, состояние, размер, смещение),
   за ним данные сертификатов. Сценарий запуска: tools/test-root-certificates.sh. */
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <vector>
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

    struct Entry {
        uint32_t id;
        uint32_t status;
        uint64_t size;
        uint64_t offset;
    };

    uint32_t ReadU32(const uint8_t *p) {
        return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
    }

    uint64_t ReadU64(const uint8_t *p) {
        uint64_t value = 0;
        for (size_t i = 0; i < 8; i++) {
            value |= uint64_t(p[i]) << (8 * i);
        }
        return value;
    }

    void WriteU32(std::vector<uint8_t> &buffer, size_t at, uint32_t value) {
        for (size_t i = 0; i < 4; i++) {
            buffer[at + i] = static_cast<uint8_t>(value >> (8 * i));
        }
    }

    void WriteU64(std::vector<uint8_t> &buffer, size_t at, uint64_t value) {
        for (size_t i = 0; i < 8; i++) {
            buffer[at + i] = static_cast<uint8_t>(value >> (8 * i));
        }
    }

    Entry ReadEntry(const std::vector<uint8_t> &buffer, size_t index) {
        const uint8_t *p = buffer.data() + index * EntrySize;
        return Entry{ReadU32(p), ReadU32(p + 4), ReadU64(p + 8), ReadU64(p + 16)};
    }

    /* Один сертификат выдуманного размера: содержимое определяется номером, чтобы замечать подмены. */
    void FillCert(std::vector<uint8_t> &buffer, size_t at, uint64_t size, uint8_t tag) {
        for (uint64_t i = 0; i < size; i++) {
            buffer[at + static_cast<size_t>(i)] = static_cast<uint8_t>(tag * 31 + i * 7 + 1);
        }
    }

    bool CertIs(const std::vector<uint8_t> &buffer, size_t at, uint64_t size, uint8_t tag) {
        for (uint64_t i = 0; i < size; i++) {
            if (buffer[at + static_cast<size_t>(i)] != static_cast<uint8_t>(tag * 31 + i * 7 + 1)) {
                return false;
            }
        }
        return true;
    }

    struct List {
        std::vector<uint8_t> buffer;
        std::vector<uint64_t> sizes;
        std::vector<uint8_t> tags;
        size_t replaced;   /* индекс записи устаревшего корня или NoEntry */
    };
    constexpr size_t NoEntry = static_cast<size_t>(-1);

    /* Собирает список так, как его пишет настоящая служба: описатели подряд, за ними данные по порядку. */
    List BuildList(const std::vector<uint64_t> &sizes, size_t replaced, size_t tail, uint32_t replaced_status) {
        List list;
        list.sizes = sizes;
        list.replaced = replaced;
        uint64_t data_size = 0;
        for (uint64_t size : sizes) {
            data_size += size;
        }
        list.buffer.assign(sizes.size() * EntrySize + static_cast<size_t>(data_size) + tail, 0xEE);
        uint64_t offset = sizes.size() * EntrySize;
        for (size_t i = 0; i < sizes.size(); i++) {
            const uint8_t tag = static_cast<uint8_t>(i + 1);
            list.tags.push_back(tag);
            FillCert(list.buffer, static_cast<size_t>(offset), sizes[i], tag);
            WriteU32(list.buffer, i * EntrySize, i == replaced ? ReplacedCertificateId : static_cast<uint32_t>(1000 + i));
            WriteU32(list.buffer, i * EntrySize + 4, i == replaced ? replaced_status : TrustedStatus);
            WriteU64(list.buffer, i * EntrySize + 8, sizes[i]);
            WriteU64(list.buffer, i * EntrySize + 16, offset);
            offset += sizes[i];
        }
        return list;
    }

    Mode ModeOf(const List &list) {
        return list.replaced == NoEntry ? Mode::Append : Mode::Replace;
    }

    /* Сверяет список после обработки с эталоном: записи по порядку, данные по смещениям, состояние доверия. */
    void CheckAgainstReference(const List &list, const std::vector<uint8_t> &actual, uint32_t count, AugmentResult result) {
        const bool replace = list.replaced != NoEntry;
        const size_t expected_count = list.sizes.size() + (replace ? 0 : 1);
        Check(result == (replace ? AugmentResult::Replaced : AugmentResult::Appended), "результат соответствует режиму");
        Check(count == expected_count, "число записей");
        if (count != expected_count) {
            return;
        }
        uint64_t offset = expected_count * EntrySize;
        for (size_t i = 0; i < list.sizes.size(); i++) {
            const Entry entry = ReadEntry(actual, i);
            const bool is_root = replace && i == list.replaced;
            const uint64_t size = is_root ? RootCertificateDerSize : list.sizes[i];
            Check(entry.id == (i == list.replaced ? ReplacedCertificateId : static_cast<uint32_t>(1000 + i)), "идентификатор записи на месте");
            Check(entry.status == (is_root ? TrustedStatus : TrustedStatus), "состояние доверия записи");
            Check(entry.size == size, "размер записи");
            Check(entry.offset == offset, "смещение записи: данные идут подряд");
            if (entry.offset + entry.size <= actual.size()) {
                const bool same = is_root
                    ? std::memcmp(actual.data() + entry.offset, RootCertificateDer, RootCertificateDerSize) == 0
                    : CertIs(actual, static_cast<size_t>(entry.offset), list.sizes[i], list.tags[i]);
                Check(same, is_root ? "на месте устаревшего корня лежит корень RunX" : "данные сертификата не искажены");
            }
            offset += size;
        }
        if (!replace) {
            const Entry entry = ReadEntry(actual, expected_count - 1);
            Check(entry.id == ReplacedCertificateId && entry.status == TrustedStatus && entry.size == RootCertificateDerSize && entry.offset == offset, "запись корня дописана в конец описателей");
            if (entry.offset + entry.size <= actual.size()) {
                Check(std::memcmp(actual.data() + entry.offset, RootCertificateDer, RootCertificateDerSize) == 0, "данные корня дописаны за списком");
            }
            offset += RootCertificateDerSize;
        }
        if (list.buffer.size() == actual.size() && offset + 16 <= actual.size()) {
            Check(memcmp(actual.data() + offset, list.buffer.data() + offset, 16) == 0, "данные за концом списка не тронуты");
        }
    }

    void RunCase(const List &list, size_t extra_room) {
        std::vector<uint8_t> actual = list.buffer;
        const Mode mode = ModeOf(list);
        uint32_t buffer_size = static_cast<uint32_t>(list.buffer.size());
        Check(AdjustBufferSize(buffer_size, mode), "размер буфера увеличивается");
        actual.resize(buffer_size + extra_room, 0xEE);
        uint32_t count = static_cast<uint32_t>(list.sizes.size());
        const AugmentResult result = Augment(actual.data(), actual.size(), count, mode);
        CheckAgainstReference(list, actual, count, result);
    }

    /* Детерминированный генератор. */
    struct Random {
        uint64_t state = 0x9E3779B97F4A7C15ull;
        uint64_t Next() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            return state;
        }
        size_t Below(size_t bound) {
            return static_cast<size_t>(Next() % bound);
        }
    };

    void TestFixed() {
        Check(RequestsReplaced(nullptr, 0) == false, "пустой запрос не просит устаревший корень");
        const uint32_t all[] = {AllCertificatesId};
        const uint32_t some[] = {1000, 1034};
        const uint32_t with_old[] = {1000, ReplacedCertificateId};
        Check(RequestsReplaced(all, 1), "запрос «все» просит устаревший корень");
        Check(!RequestsReplaced(some, 2), "запрос без устаревшего корня");
        Check(RequestsReplaced(with_old, 2), "запрос с устаревшим корнем");
        Check(ModeFor(true, true) == Mode::Replace && ModeFor(true, false) == Mode::Append && ModeFor(false, true) == Mode::Append, "режим по запросу и хранилищу");
        uint32_t size = 1000;
        size = 1000;
        Check(AdjustBufferSize(size, Mode::Append) && size == 1000 + EntrySize + RootCertificateDerSize, "размер при дописывании учитывает описатель");
        size = 1000;
        Check(AdjustBufferSize(size, Mode::Replace) && size == 1000 + RootCertificateDerSize, "размер при замене: запас на полный корень");
        size = std::numeric_limits<uint32_t>::max() - 3;
        Check(!AdjustBufferSize(size, Mode::Append), "переполнение оставляет размер прежним");
        Check(SizeDelta(Mode::Replace) == static_cast<ptrdiff_t>(RootCertificateDerSize), "поправка при замене");
    }

    void TestReplaceGrowsAndShrinks() {
        /* Устаревший корень меньше корня RunX: список растёт. */
        RunCase(BuildList({120, 365, 80}, 1, 0, 0), 0);
        RunCase(BuildList({365, 90}, 0, 0, 3), 64);
        RunCase(BuildList({50, 70, 365}, 2, 8, TrustedStatus), 0);
        /* Устаревший корень больше корня RunX: список ужимается. */
        RunCase(BuildList({600, 900, 40}, 1, 0, 0), 0);
        RunCase(BuildList({1000}, 0, 0, 0), 16);
        /* Ровно такого же размера. */
        RunCase(BuildList({RootCertificateDerSize, 10}, 0, 0, 0), 0);
        /* Один сертификат в списке. */
        RunCase(BuildList({365}, 0, 0, 2), 0);
    }

    void TestAppend() {
        RunCase(BuildList({100, 200}, NoEntry, 0, 0), 0);
        RunCase(BuildList({}, NoEntry, 0, 0), 0);
        RunCase(BuildList({900, 5, 61}, NoEntry, 32, 0), 8);
    }

    void TestRandom() {
        Random random;
        for (int round = 0; round < 400; round++) {
            std::vector<uint64_t> sizes;
            const size_t count = random.Below(12);
            for (size_t i = 0; i < count; i++) {
                sizes.push_back(1 + random.Below(1000));
            }
            const bool with_old = count > 0 && random.Below(2) == 1;
            const size_t replaced = with_old ? random.Below(count) : NoEntry;
            const uint32_t status = random.Below(4);
            RunCase(BuildList(sizes, replaced, random.Below(64), status), random.Below(200));
            if (failures > 0) {
                std::printf("итерация %d, записей %zu, устаревший %zu\n", round, count, replaced);
                return;
            }
        }
    }

    void TestUnchanged() {
        std::vector<uint64_t> sizes = {100, 365, 80};
        List list = BuildList(sizes, 1, 0, 0);
        /* Буфер точного размера под замену, но описатель указывает за границы буфера. */
        std::vector<uint8_t> actual = list.buffer;
        WriteU64(actual, 2 * EntrySize + 8, 1u << 20);
        uint32_t count = 3;
        Check(Augment(actual.data(), actual.size(), count, Mode::Replace) == AugmentResult::Unchanged && count == 3, "размер записи за границами буфера");

        actual = list.buffer;
        WriteU64(actual, 1 * EntrySize + 16, 4);
        count = 3;
        Check(Augment(actual.data(), actual.size(), count, Mode::Replace) == AugmentResult::Unchanged, "смещение внутри массива описателей");

        actual = list.buffer;
        count = 3;
        Check(Augment(actual.data(), 40, count, Mode::Replace) == AugmentResult::Unchanged, "массив описателей не помещается в буфер");

        actual = list.buffer;
        count = 3;
        Check(Augment(actual.data(), actual.size(), count, Mode::Replace) == AugmentResult::Unchanged, "не хватило места: буфер без запаса на рост");

        /* Запрос без устаревшего корня, а размер буфера считался для замены: дописать нельзя. */
        List plain = BuildList({100, 200}, NoEntry, 0, 0);
        actual = plain.buffer;
        count = 2;
        Check(Augment(actual.data(), actual.size(), count, Mode::Replace) == AugmentResult::Unchanged && count == 2, "режим замены без записи в ответе");

        /* Данные идут не подряд: список не трогается. */
        actual = list.buffer;
        actual.resize(actual.size() + 1024, 0xEE);
        const Entry last = ReadEntry(actual, 2);
        std::memmove(actual.data() + last.offset + 8, actual.data() + last.offset, static_cast<size_t>(last.size));
        WriteU64(actual, 2 * EntrySize + 16, last.offset + 8);
        count = 3;
        Check(Augment(actual.data(), actual.size(), count, Mode::Replace) == AugmentResult::Unchanged, "данные не подряд: список не меняется");

        count = 0;
        Check(Augment(nullptr, 16, count, Mode::Append) == AugmentResult::Unchanged, "нет буфера");
        uint8_t tiny[EntrySize * 2 + 8];
        std::memset(tiny, 0, sizeof(tiny));
        count = 0;
        Check(Augment(tiny, sizeof(tiny), count, Mode::Append) == AugmentResult::Unchanged, "пустому списку не хватило места под корень");
    }

}

int main() {
    TestFixed();
    TestReplaceGrowsAndShrinks();
    TestAppend();
    TestRandom();
    TestUnchanged();
    if (failures == 0) {
        std::printf("Список корневых сертификатов: все проверки пройдены, корень %zu байт, описатель %zu байт\n", RootCertificateDerSize, EntrySize);
        return 0;
    }
    std::printf("Непройденных проверок: %d\n", failures);
    return 1;
}
