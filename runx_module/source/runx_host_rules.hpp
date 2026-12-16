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
#include <vapours.hpp>
#include "runx_config_line_reader.hpp"
#include "runx_web_arg.hpp"

namespace ams::runx {

    constexpr size_t ReplaceRuleCountMax = 256;
    constexpr size_t WebRuleCountMax = 16;
    constexpr size_t DenySuffixCountMax = 256;

    enum class HostDecisionType {
        Pass,    /* Имя передаётся службе без изменений. */
        Replace, /* Модуль передаёт службе новое имя. */
        Block,   /* Запрос не передаётся службе, соединение не устанавливается. */
    };

    struct HostDecision {
        HostDecisionType type;
        const char *replacement;  /* Новое имя, заполнено только для Replace. */
        const char *block_reason; /* Причина блокировки, заполнена только для Block. */
    };

    /* Состояние имени сервера соединения. */
    enum class HostNameDecision {
        NotSet,   /* Имя ещё не устанавливалось. */
        Passed,   /* Имя передано службе без изменений. */
        Replaced, /* Службе передано имя сервера RunX. */
        Blocked,  /* Имя запрещено, запросы соединения службе не передаются. */
    };

    struct ReplaceRule {
        char original[ConfigLineLengthMax + 1];    /* Для правила с "*." здесь домен без префикса. */
        char replacement[ConfigLineLengthMax + 1];
        bool is_wildcard;
    };

    /* Правило адреса страницы в браузере консоли: строка hosts.txt с префиксом «web:». */
    struct WebRule {
        char original[ConfigLineLengthMax + 1];    /* Для правила с "*." здесь домен без префикса. */
        char replacement[ConfigLineLengthMax + 1]; /* Шаблон адреса без обозначения хвоста. */
        bool is_wildcard;
        web_arg::PageTail tail;
    };

    class HostRules {
        public:
            /* Читает hosts.txt и deny.txt с карты памяти. Отсутствие файла не считается ошибкой. */
            void Load();

            size_t GetReplaceRuleCount() const { return m_replace_rule_count; }
            size_t GetWebRuleCount() const { return m_web_rule_count; }
            size_t GetDenySuffixCount() const { return m_deny_suffix_count; }

            /* Решение для имени сервера. Сначала ищется правило замены, затем проверяются суффиксы блокировки. */
            HostDecision Decide(const char *host, size_t host_size) const;

            /* Решение для имени сервера из адреса страницы в браузере: правило строки с префиксом «web:». */
            HostDecision DecidePage(const char *host, size_t host_size, web_arg::PageTail *out_tail) const;
        private:
            void LoadReplaceRules(const char *path);
            void LoadDenySuffixes(const char *path);

            /* Разбирает строку файла. Возвращает nullptr, если запись добавлена или строка пустая, иначе причину отказа. */
            const char *AddReplaceRule(char *text);
            const char *AddWebRule(char *text);
            const char *AddDenySuffix(char *text);

            void LogSkippedLine(const char *path, size_t line_number, const char *reason, bool *out_limit_logged) const;

            bool IsDenied(const char *host, size_t host_size, const char **out_reason) const;
        private:
            ReplaceRule m_replace_rules[ReplaceRuleCountMax]{};
            size_t m_replace_rule_count = 0;
            WebRule m_web_rules[WebRuleCountMax]{};
            size_t m_web_rule_count = 0;
            char m_deny_suffixes[DenySuffixCountMax][ConfigLineLengthMax + 1]{};
            size_t m_deny_suffix_count = 0;
    };

    extern HostRules g_host_rules;
}
