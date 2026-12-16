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
#include "runx_host_matching.hpp"
#include "runx_host_rules.hpp"
#include "runx_log.hpp"
#include <stratosphere.hpp>

namespace ams::runx {

constinit HostRules g_host_rules;

namespace {

using namespace host_matching;

constexpr size_t ConfigPathLengthMax = 0x80;

/* Домены Nintendo, обращения к которым блокируются всегда. */
constexpr const char * const BuiltInDeniedSuffixes[] = {
    "nintendo.net",
    "nintendo.com",
    "nintendowifi.net",
    "nintendo.co.jp",
    "nintendo.co.uk",
    "nintendo.de",
    "nintendo.fr",
    "nintendo.es",
    "nintendo.it",
    "nintendo.nl",
    "nintendo.co.kr",
    "nintendo.com.au",
    "nintendo.co.nz",
    "nintendo.tw",
    "nintendo.hk",
};

/* Причины отказа в добавлении записи и причины блокировки. RuleLimitReason сравнивается по адресу, поэтому все причины заданы именованными константами. */
constexpr const char * const BuiltInDenyReason   = "домен Nintendo";
constexpr const char * const CustomDenyReason    = "суффикс из deny.txt";
constexpr const char * const RuleLimitReason     = "превышен предел количества записей";
constexpr const char * const LineTooLongReason   = "строка длиннее 255 символов";
constexpr const char * const NoSeparatorReason   = "нет знака =";
constexpr const char * const EmptyNameReason     = "пустое имя";
constexpr const char * const WildcardNameReason  = "новое имя не может начинаться с *.";
constexpr const char * const WebTemplateReason  = "шаблон адреса страницы должен начинаться с http:// или https://";

bool IsBlank(char c) {
    return c == ' ' || c == '\t';
}

/* Убирает пробелы и табуляцию с обеих сторон строки. Возвращает начало строки. */
char *Trim(char *text) {
    while (IsBlank(*text)) {
        text++;
    }

    size_t length = static_cast<size_t>(util::Strlen(text));
    while (length > 0 && IsBlank(text[length - 1])) {
        text[--length] = '\0';
    }

    return text;
}

/* Убирает комментарий: всё от решётки до конца строки. */
void CutComment(char *text) {
    if (char *comment = std::strchr(text, '#'); comment != nullptr) {
        *comment = '\0';
    }
}

}

void HostRules::Load() {
    /* Каталог конфигурации модуль не создаёт: файлы наполняет владелец консоли. */
    char path[ConfigPathLengthMax];

    util::SNPrintf(path, sizeof(path), "%s:/atmosphere/config/runx-module/hosts.txt", ams::fs::impl::SdCardFileSystemMountName);
    this->LoadReplaceRules(path);

    util::SNPrintf(path, sizeof(path), "%s:/atmosphere/config/runx-module/deny.txt", ams::fs::impl::SdCardFileSystemMountName);
    this->LoadDenySuffixes(path);

    LogLine("Правил замены: %u, правил адреса страницы: %u, дополнительных суффиксов блокировки: %u", static_cast<u32>(m_replace_rule_count), static_cast<u32>(m_web_rule_count), static_cast<u32>(m_deny_suffix_count));
}

void HostRules::LoadReplaceRules(const char *path) {
    ConfigLineReader reader;

    const auto open_result = reader.Open(path);
    if (R_FAILED(open_result)) {
        if (fs::ResultPathNotFound::Includes(open_result)) {
            /* Без файла замена выключена, остаются блокировка и пропуск. */
            LogLine("Файл %s не найден: замена имён выключена", path);
        } else {
            LogLine("Не удалось открыть %s: ошибка %u-%u", path, open_result.GetModule(), open_result.GetDescription());
        }
        return;
    }
    ON_SCOPE_EXIT { reader.Close(); };

    bool limit_logged = false;
    while (true) {
        ConfigLine line;
        bool has_line = false;

        const auto read_result = reader.Next(line, std::addressof(has_line));
        if (R_FAILED(read_result)) {
            LogLine("Ошибка чтения %s: ошибка %u-%u", path, read_result.GetModule(), read_result.GetDescription());
            break;
        }
        if (!has_line) {
            break;
        }

        const char *skip_reason = line.is_too_long ? LineTooLongReason : this->AddReplaceRule(line.text);
        this->LogSkippedLine(path, line.number, skip_reason, std::addressof(limit_logged));
    }
}

/* Строка вида «web:имя=шаблон». Шаблон начинается с http:// или https://. Хвост «?*» означает строку
   запроса прежнего адреса после знака вопроса, хвост «*» означает путь прежнего адреса со строкой запроса. */
const char *HostRules::AddWebRule(char *text) {
    char *entry = Trim(text);
    if (*entry == '\0') {
        return nullptr;
    }

    char *separator = std::strchr(entry, '=');
    if (separator == nullptr) {
        return NoSeparatorReason;
    }

    *separator = '\0';
    char *original = Trim(entry);
    char *replacement = Trim(separator + 1);

    bool is_wildcard = false;
    if (original[0] == '*' && original[1] == '.') {
        is_wildcard = true;
        original += 2;
    }
    if (*original == '\0' || *replacement == '\0') {
        return EmptyNameReason;
    }

    web_arg::PageTail tail = web_arg::PageTail::None;
    size_t length = util::Strlen(replacement);
    if (length >= 2 && replacement[length - 1] == '*' && replacement[length - 2] == '?') {
        replacement[length - 2] = '\0';
        tail = web_arg::PageTail::Query;
    } else if (length >= 1 && replacement[length - 1] == '*') {
        replacement[length - 1] = '\0';
        tail = web_arg::PageTail::PathQuery;
    }
    if (std::strncmp(replacement, "http://", 7) != 0 && std::strncmp(replacement, "https://", 8) != 0) {
        return WebTemplateReason;
    }
    if (m_web_rule_count >= WebRuleCountMax) {
        return RuleLimitReason;
    }

    WebRule &rule = m_web_rules[m_web_rule_count++];
    util::Strlcpy(rule.original, original, static_cast<int>(sizeof(rule.original)));
    util::Strlcpy(rule.replacement, replacement, static_cast<int>(sizeof(rule.replacement)));
    rule.is_wildcard = is_wildcard;
    rule.tail = tail;

    return nullptr;
}

HostDecision HostRules::DecidePage(const char *host, size_t host_size, web_arg::PageTail *out_tail) const {
    if (out_tail != nullptr) {
        *out_tail = web_arg::PageTail::None;
    }
    host_size = TrimTrailingDots(host, host_size);
    for (size_t i = 0; i < m_web_rule_count; i++) {
        const WebRule &rule = m_web_rules[i];
        const bool matches = rule.is_wildcard ? IsSubdomain(host, host_size, rule.original)
                                              : IsSameHost(host, host_size, rule.original);
        if (matches) {
            if (out_tail != nullptr) {
                *out_tail = rule.tail;
            }
            return HostDecision{HostDecisionType::Replace, rule.replacement, nullptr};
        }
    }
    return HostDecision{HostDecisionType::Pass, nullptr, nullptr};
}

void HostRules::LoadDenySuffixes(const char *path) {
    ConfigLineReader reader;

    const auto open_result = reader.Open(path);
    if (R_FAILED(open_result)) {
        /* Файл необязательный: встроенных доменов Nintendo достаточно для работы. */
        if (!fs::ResultPathNotFound::Includes(open_result)) {
            LogLine("Не удалось открыть %s: ошибка %u-%u", path, open_result.GetModule(), open_result.GetDescription());
        }
        return;
    }
    ON_SCOPE_EXIT { reader.Close(); };

    bool limit_logged = false;
    while (true) {
        ConfigLine line;
        bool has_line = false;

        const auto read_result = reader.Next(line, std::addressof(has_line));
        if (R_FAILED(read_result)) {
            LogLine("Ошибка чтения %s: ошибка %u-%u", path, read_result.GetModule(), read_result.GetDescription());
            break;
        }
        if (!has_line) {
            break;
        }

        const char *skip_reason = line.is_too_long ? LineTooLongReason : this->AddDenySuffix(line.text);
        this->LogSkippedLine(path, line.number, skip_reason, std::addressof(limit_logged));
    }
}

const char *HostRules::AddReplaceRule(char *text) {
    CutComment(text);

    char *entry = Trim(text);
    if (*entry == '\0') {
        return nullptr;
    }

    /* Строка с префиксом «web:» задаёт адрес страницы в браузере консоли, а не замену имени в службе TLS. */
    if (std::strncmp(entry, "web:", 4) == 0) {
        return this->AddWebRule(entry + 4);
    }

    char *separator = std::strchr(entry, '=');
    if (separator == nullptr) {
        return NoSeparatorReason;
    }

    *separator = '\0';
    char *original = Trim(entry);
    char *replacement = Trim(separator + 1);

    bool is_wildcard = false;
    if (original[0] == '*' && original[1] == '.') {
        is_wildcard = true;
        original += 2;
    }

    if (*original == '\0' || *replacement == '\0') {
        return EmptyNameReason;
    }
    if (replacement[0] == '*') {
        return WildcardNameReason;
    }
    if (m_replace_rule_count >= ReplaceRuleCountMax) {
        return RuleLimitReason;
    }

    ReplaceRule &rule = m_replace_rules[m_replace_rule_count++];
    util::Strlcpy(rule.original, original, static_cast<int>(sizeof(rule.original)));
    util::Strlcpy(rule.replacement, replacement, static_cast<int>(sizeof(rule.replacement)));
    rule.is_wildcard = is_wildcard;

    return nullptr;
}

const char *HostRules::AddDenySuffix(char *text) {
    CutComment(text);

    char *entry = Trim(text);
    if (*entry == '\0') {
        return nullptr;
    }

    /* Точка в начале записи необязательна: записи ".example.com" и "example.com" равнозначны. */
    while (*entry == '.') {
        entry++;
    }
    if (*entry == '\0') {
        return EmptyNameReason;
    }
    if (m_deny_suffix_count >= DenySuffixCountMax) {
        return RuleLimitReason;
    }

    util::Strlcpy(m_deny_suffixes[m_deny_suffix_count++], entry, static_cast<int>(sizeof(m_deny_suffixes[0])));

    return nullptr;
}

void HostRules::LogSkippedLine(const char *path, size_t line_number, const char *reason, bool *out_limit_logged) const {
    if (reason == nullptr) {
        return;
    }

    /* О превышении предела сообщаем один раз, чтобы не заполнять лог. */
    if (reason == RuleLimitReason) {
        if (*out_limit_logged) {
            return;
        }
        *out_limit_logged = true;
    }

    LogLine("Файл %s, строка %u: запись пропущена (%s)", path, static_cast<u32>(line_number), reason);
}

bool HostRules::IsDenied(const char *host, size_t host_size, const char **out_reason) const {
    for (const char *suffix : BuiltInDeniedSuffixes) {
        if (IsDomainOrSubdomain(host, host_size, suffix)) {
            *out_reason = BuiltInDenyReason;
            return true;
        }
    }

    for (size_t i = 0; i < m_deny_suffix_count; i++) {
        if (IsDomainOrSubdomain(host, host_size, m_deny_suffixes[i])) {
            *out_reason = CustomDenyReason;
            return true;
        }
    }

    return false;
}

HostDecision HostRules::Decide(const char *host, size_t host_size) const {
    host_size = TrimTrailingDots(host, host_size);

    /* Правило замены важнее блокировки: заменённое имя службе принадлежит RunX. */
    for (size_t i = 0; i < m_replace_rule_count; i++) {
        const ReplaceRule &rule = m_replace_rules[i];
        const bool matches = rule.is_wildcard ? IsSubdomain(host, host_size, rule.original)
                                              : IsSameHost(host, host_size, rule.original);
        if (matches) {
            return HostDecision{HostDecisionType::Replace, rule.replacement, nullptr};
        }
    }

    const char *reason = nullptr;
    if (this->IsDenied(host, host_size, std::addressof(reason))) {
        return HostDecision{HostDecisionType::Block, nullptr, reason};
    }

    return HostDecision{HostDecisionType::Pass, nullptr, nullptr};
}

}
