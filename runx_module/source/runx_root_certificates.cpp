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
#include <cstring>
#include <limits>
#include "runx_root_certificates.hpp"

namespace ams::runx::root_certificates {

    namespace {

        constexpr size_t NoEntry = static_cast<size_t>(-1);

        uint32_t ReadU32(const uint8_t *bytes) {
            return uint32_t(bytes[0]) | uint32_t(bytes[1]) << 8 | uint32_t(bytes[2]) << 16 | uint32_t(bytes[3]) << 24;
        }

        uint64_t ReadU64(const uint8_t *bytes) {
            uint64_t value = 0;
            for (size_t i = 0; i < 8; i++) {
                value |= uint64_t(bytes[i]) << (8 * i);
            }
            return value;
        }

        void WriteU32(uint8_t *bytes, uint32_t value) {
            for (size_t i = 0; i < 4; i++) {
                bytes[i] = static_cast<uint8_t>(value >> (8 * i));
            }
        }

        void WriteU64(uint8_t *bytes, uint64_t value) {
            for (size_t i = 0; i < 8; i++) {
                bytes[i] = static_cast<uint8_t>(value >> (8 * i));
            }
        }

        struct Entry {
            uint32_t id;
            uint32_t status;
            uint64_t size;
            uint64_t offset;
        };

        Entry ReadEntry(const uint8_t *bytes, size_t index) {
            const uint8_t *entry = bytes + index * EntrySize;
            return Entry{ReadU32(entry), ReadU32(entry + 4), ReadU64(entry + 8), ReadU64(entry + 16)};
        }

        void WriteEntry(uint8_t *bytes, size_t index, const Entry &entry) {
            uint8_t *out = bytes + index * EntrySize;
            WriteU32(out, entry.id);
            WriteU32(out + 4, entry.status);
            WriteU64(out + 8, entry.size);
            WriteU64(out + 16, entry.offset);
        }

        uint64_t LengthOf(const Entry &entry, size_t replaced_index, size_t index) {
            return index == replaced_index ? static_cast<uint64_t>(RootCertificateDerSize) : entry.size;
        }

        /* Подготовка: проверяет описатели, находит устаревшую запись и конец данных списка. */
        bool Inspect(const uint8_t *bytes, size_t buffer_size, uint32_t certificates_count, size_t &replaced_index, uint64_t &data_end) {
            const size_t count = certificates_count;
            if (count > buffer_size / EntrySize) {
                return false;
            }
            replaced_index = NoEntry;
            data_end = static_cast<uint64_t>(count * EntrySize);
            for (size_t i = 0; i < count; i++) {
                const Entry entry = ReadEntry(bytes, i);
                if (entry.offset < count * EntrySize || entry.size > buffer_size || entry.offset > buffer_size - entry.size) {
                    return false;
                }
                if (entry.offset + entry.size > data_end) {
                    data_end = entry.offset + entry.size;
                }
                if (entry.id == ReplacedCertificateId && replaced_index == NoEntry) {
                    replaced_index = i;
                }
            }
            return true;
        }

        /* Замена: данные списка перепаковываются по порядку записей, устаревший сертификат меняется на корень.
           При росте списка записи переносятся с конца: место назначения каждой записи заходит только на уже
           перенесённые данные. При уменьшении переносятся с начала по той же причине. */
        AugmentResult Replace(uint8_t *bytes, size_t buffer_size, uint32_t certificates_count, size_t replaced_index) {
            const size_t count = certificates_count;
            uint64_t new_end = static_cast<uint64_t>(count * EntrySize);
            for (size_t i = 0; i < count; i++) {
                new_end += LengthOf(ReadEntry(bytes, i), replaced_index, i);
            }
            if (new_end > buffer_size) {
                return AugmentResult::Unchanged;
            }
            /* Перенос на месте безопасен, только когда данные списка идут подряд в порядке записей:
               настоящая служба пишет их так. Иной расклад не трогается. */
            uint64_t packed = static_cast<uint64_t>(count * EntrySize);
            for (size_t i = 0; i < count; i++) {
                const Entry entry = ReadEntry(bytes, i);
                if (entry.offset != packed) {
                    return AugmentResult::Unchanged;
                }
                packed += entry.size;
            }
            const bool grows = RootCertificateDerSize >= ReadEntry(bytes, replaced_index).size;
            if (grows) {
                uint64_t cursor_end = new_end;
                for (size_t i = count; i-- > 0;) {
                    const Entry entry = ReadEntry(bytes, i);
                    const uint64_t length = LengthOf(entry, replaced_index, i);
                    const uint64_t target = cursor_end - length;
                    if (i == replaced_index) {
                        std::memcpy(bytes + target, RootCertificateDer, RootCertificateDerSize);
                    } else if (target != entry.offset) {
                        std::memmove(bytes + target, bytes + entry.offset, static_cast<size_t>(entry.size));
                    }
                    cursor_end = target;
                }
            } else {
                uint64_t cursor = static_cast<uint64_t>(count * EntrySize);
                for (size_t i = 0; i < count; i++) {
                    const Entry entry = ReadEntry(bytes, i);
                    const uint64_t length = LengthOf(entry, replaced_index, i);
                    if (i == replaced_index) {
                        std::memcpy(bytes + cursor, RootCertificateDer, RootCertificateDerSize);
                    } else if (cursor != entry.offset) {
                        std::memmove(bytes + cursor, bytes + entry.offset, static_cast<size_t>(entry.size));
                    }
                    cursor += length;
                }
            }
            uint64_t cursor = static_cast<uint64_t>(count * EntrySize);
            for (size_t i = 0; i < count; i++) {
                Entry entry = ReadEntry(bytes, i);
                entry.offset = cursor;
                if (i == replaced_index) {
                    entry.size   = RootCertificateDerSize;
                    entry.status = TrustedStatus;
                }
                cursor += LengthOf(entry, replaced_index, i);
                WriteEntry(bytes, i, entry);
            }
            return AugmentResult::Replaced;
        }

        /* Дописывание: данные списка сдвигаются на один описатель, в освободившемся месте описателей
           появляется запись корня, данные корня записываются за данными списка. */
        AugmentResult Append(uint8_t *bytes, size_t buffer_size, uint32_t &certificates_count, uint64_t data_end) {
            const size_t count = certificates_count;
            const uint64_t new_end = data_end + EntrySize + RootCertificateDerSize;
            if (new_end > buffer_size) {
                return AugmentResult::Unchanged;
            }
            const size_t span = static_cast<size_t>(data_end - count * EntrySize);
            if (span > 0) {
                std::memmove(bytes + count * EntrySize + EntrySize, bytes + count * EntrySize, span);
            }
            for (size_t i = 0; i < count; i++) {
                Entry entry = ReadEntry(bytes, i);
                entry.offset += EntrySize;
                WriteEntry(bytes, i, entry);
            }
            const Entry root{ReplacedCertificateId, TrustedStatus, RootCertificateDerSize, data_end + EntrySize};
            WriteEntry(bytes, count, root);
            std::memcpy(bytes + data_end + EntrySize, RootCertificateDer, RootCertificateDerSize);
            certificates_count++;
            return AugmentResult::Appended;
        }

    }

    bool ContainsId(const uint32_t *ids, size_t id_count, uint32_t id) {
        if (ids == nullptr) {
            return false;
        }
        for (size_t i = 0; i < id_count; i++) {
            if (ids[i] == id) {
                return true;
            }
        }
        return false;
    }

    bool RequestsReplaced(const uint32_t *ids, size_t id_count) {
        return ContainsId(ids, id_count, ReplacedCertificateId) || ContainsId(ids, id_count, AllCertificatesId);
    }

    bool AdjustBufferSize(uint32_t &buffer_size, Mode mode) {
        const int64_t adjusted = static_cast<int64_t>(buffer_size) + static_cast<int64_t>(SizeDelta(mode));
        if (adjusted < 0 || adjusted > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
            return false;
        }
        buffer_size = static_cast<uint32_t>(adjusted);
        return true;
    }

    AugmentResult Augment(void *buffer, size_t buffer_size, uint32_t &certificates_count, Mode mode) {
        if (buffer == nullptr) {
            return AugmentResult::Unchanged;
        }
        uint8_t *bytes = static_cast<uint8_t *>(buffer);
        size_t replaced_index = NoEntry;
        uint64_t data_end = 0;
        if (!Inspect(bytes, buffer_size, certificates_count, replaced_index, data_end)) {
            return AugmentResult::Unchanged;
        }
        if (replaced_index != NoEntry) {
            return Replace(bytes, buffer_size, certificates_count, replaced_index);
        }
        if (mode == Mode::Replace) {
            /* Размер буфера считался для замены, а записи в ответе нет: на дописывание места может не хватить. */
            return AugmentResult::Unchanged;
        }
        return Append(bytes, buffer_size, certificates_count, data_end);
    }

}
