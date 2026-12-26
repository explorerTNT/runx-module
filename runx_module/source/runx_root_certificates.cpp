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

    bool MeasureCertificate(const void *certificate, size_t remaining, size_t &length) {
        const uint8_t *bytes = static_cast<const uint8_t *>(certificate);
        length = 0;
        if (remaining < 2 || bytes[0] != 0x30) {
            return false;
        }
        const uint8_t first = bytes[1];
        size_t header = 2;
        size_t content = 0;
        if (first < 0x80) {
            content = first;
        } else {
            const size_t count = first & 0x7F;
            if (count == 0 || count > 4 || count + 2 > remaining) {
                return false;
            }
            for (size_t i = 0; i < count; i++) {
                content = (content << 8) | bytes[2 + i];
            }
            header = 2 + count;
        }
        length = header + content;
        return length <= remaining;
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

    ptrdiff_t SizeDelta(const void *replaced, size_t replaced_size) {
        const ptrdiff_t own = static_cast<ptrdiff_t>(RootCertificateDerSize);
        return replaced != nullptr ? own - static_cast<ptrdiff_t>(replaced_size) : own;
    }

    bool AdjustBufferSize(uint32_t &buffer_size, const void *replaced, size_t replaced_size) {
        const int64_t adjusted = static_cast<int64_t>(buffer_size) + static_cast<int64_t>(SizeDelta(replaced, replaced_size));
        if (adjusted < 0 || adjusted > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
            return false;
        }
        buffer_size = static_cast<uint32_t>(adjusted);
        return true;
    }

    AugmentResult Augment(void *buffer, size_t buffer_size, uint32_t &certificates_count, const void *replaced, size_t replaced_size) {
        if (buffer == nullptr || (certificates_count > 0 && buffer_size == 0)) {
            return AugmentResult::Unchanged;
        }
        const uint8_t *bytes = static_cast<const uint8_t *>(buffer);
        size_t offset = 0;
        size_t replaced_offset = 0;
        bool found = false;
        for (uint32_t i = 0; i < certificates_count; i++) {
            size_t length = 0;
            if (!MeasureCertificate(bytes + offset, buffer_size - offset, length)) {
                return AugmentResult::Unchanged;
            }
            if (replaced != nullptr && length == replaced_size && std::memcmp(bytes + offset, replaced, length) == 0) {
                replaced_offset = offset;
                found = true;
            }
            offset += length;
        }
        if (found) {
            const size_t grown = static_cast<size_t>(static_cast<ptrdiff_t>(offset) + SizeDelta(replaced, replaced_size));
            if (grown > buffer_size) {
                return AugmentResult::Unchanged;
            }
            uint8_t *out = static_cast<uint8_t *>(buffer);
            const size_t tail = offset - replaced_offset - replaced_size;
            if (RootCertificateDerSize != replaced_size) {
                std::memmove(out + replaced_offset + RootCertificateDerSize, out + replaced_offset + replaced_size, tail);
            }
            std::memcpy(out + replaced_offset, RootCertificateDer, RootCertificateDerSize);
            return AugmentResult::Replaced;
        }
        if (offset + RootCertificateDerSize > buffer_size) {
            return AugmentResult::Unchanged;
        }
        std::memcpy(static_cast<uint8_t *>(buffer) + offset, RootCertificateDer, RootCertificateDerSize);
        certificates_count++;
        return AugmentResult::Appended;
    }

}
