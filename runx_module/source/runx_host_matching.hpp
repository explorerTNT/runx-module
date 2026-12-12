/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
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
#include <stddef.h>

namespace ams::runx {
namespace host_matching {

    /* Функции сравнения имён ничего не знают о платформе, поэтому их можно проверить на компьютере. */

    constexpr inline size_t Length(const char *text) {
        size_t length = 0;
        while (text[length] != '\0') {
            length++;
        }
        return length;
    }

    /* Отбрасывает точки в конце имени: они не являются частью домена. */
    constexpr inline size_t TrimTrailingDots(const char *host, size_t host_size) {
        while (host_size > 0 && host[host_size - 1] == '.') {
            host_size--;
        }
        return host_size;
    }

    /* Приводит к нижнему регистру только латинские буквы. */
    constexpr inline char ToLowerAscii(char c) {
        const auto symbol = static_cast<unsigned char>(c);
        if ('A' <= symbol && symbol <= 'Z') {
            return static_cast<char>(symbol + ('a' - 'A'));
        }
        return c;
    }

    /* Сравнивает имя с образцом без учёта регистра. */
    constexpr inline bool IsSameHost(const char *host, size_t host_size, const char *pattern) {
        size_t i = 0;
        for (; i < host_size && pattern[i] != '\0'; i++) {
            if (ToLowerAscii(host[i]) != ToLowerAscii(pattern[i])) {
                return false;
            }
        }

        return i == host_size && pattern[i] == '\0';
    }

    /* Проверяет, что имя равно домену или является его поддоменом. Совпадение начинается на границе метки. */
    constexpr inline bool IsDomainOrSubdomain(const char *host, size_t host_size, const char *domain) {
        const size_t domain_size = Length(domain);
        if (host_size < domain_size) {
            return false;
        }

        const size_t offset = host_size - domain_size;
        if (offset > 0 && host[offset - 1] != '.') {
            return false;
        }

        return IsSameHost(host + offset, domain_size, domain);
    }

    /* Проверяет, что имя является поддоменом домена. Сам домен без префикса не считается. */
    constexpr inline bool IsSubdomain(const char *host, size_t host_size, const char *domain) {
        const size_t domain_size = Length(domain);
        if (host_size <= domain_size) {
            return false;
        }

        return IsDomainOrSubdomain(host, host_size, domain);
    }

}
}
