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
#include "runx_device_cert.hpp"

namespace ams::runx::device_cert {

    namespace {

        /* Настоящий сертификат устройства в архиве PKCS#12 занимает больше килобайта. */
        constexpr size_t MinimumCertificateSize = 256;

        bool g_fallback_enabled = false;

    }

    void SetFallbackEnabled(bool enabled) {
        g_fallback_enabled = enabled;
    }

    bool IsFallbackEnabled() {
        return g_fallback_enabled;
    }

    bool IsBlank(const void *certificate, size_t size) {
        if (certificate == nullptr || size < MinimumCertificateSize) {
            return true;
        }
        const auto *bytes = static_cast<const unsigned char *>(certificate);
        for (size_t i = 0; i < size; ++i) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return true;
    }

    bool ShouldSubstituteBlank(const void *certificate, size_t size) {
        return g_fallback_enabled && IsBlank(certificate, size);
    }

    const void *Certificate() {
        return runx_device_cert;
    }

    size_t CertificateSize() {
        return runx_device_cert_len;
    }

}
