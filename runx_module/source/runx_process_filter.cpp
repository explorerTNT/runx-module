/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License,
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
#include "runx_process_filter.hpp"
#include "runx_log.hpp"
#include <stratosphere.hpp>

namespace ams::runx {

constinit ProcessFilter g_process_filter;

namespace {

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

/* Разбирает идентификатор программы: от 1 до 16 шестнадцатеричных цифр. */
bool TryParseProgramId(const char *text, ncm::ProgramId *out) {
    u64 value = 0;
    size_t i = 0;
    for (; text[i] != '\0'; i++) {
        if (i >= 16) {
            return false;
        }

        const char c = text[i];
        u8 digit;
        if ('0' <= c && c <= '9') {
            digit = static_cast<u8>(c - '0');
        } else if ('a' <= c && c <= 'f') {
            digit = static_cast<u8>(c - 'a' + 10);
        } else if ('A' <= c && c <= 'F') {
            digit = static_cast<u8>(c - 'A' + 10);
        } else {
            return false;
        }

        value = (value << 4) | digit;
    }

    if (i == 0) {
        return false;
    }

    *out = ncm::ProgramId{value};
    return true;
}

const char *ConfigPathFormat = "%s:/atmosphere/config/runx-module/processes.txt";
const char *BadEntryReason  = "ожидается 16 шестнадцатеричных цифр или слово applications";
const char *LimitReason     = "превышен предел количества записей";

}

void ProcessFilter::Load() {
    this->LoadLogMode();

    char path[0x80];
    util::SNPrintf(path, sizeof(path), ConfigPathFormat, ams::fs::impl::SdCardFileSystemMountName);

    ConfigLineReader reader;

    const auto open_result = reader.Open(path);
    if (R_FAILED(open_result)) {
        /* Без файла действуют настройки по умолчанию: перехватываются только игры. */
        if (!fs::ResultPathNotFound::Includes(open_result)) {
            LogLine("Не удалось открыть %s: ошибка %u-%u. Перехватываются только игры",
                    path, static_cast<unsigned>(open_result.GetModule()), static_cast<unsigned>(open_result.GetDescription()));
        }
        return;
    }
    ON_SCOPE_EXIT { reader.Close(); };

    /* Файл есть: перечисленное в нём заменяет настройки по умолчанию. */
    m_allow_applications = false;

    bool limit_logged = false;
    while (true) {
        ConfigLine line;
        bool has_line = false;

        const auto read_result = reader.Next(line, std::addressof(has_line));
        if (R_FAILED(read_result)) {
            LogLine("Ошибка чтения %s: ошибка %u-%u",
                    path, static_cast<unsigned>(read_result.GetModule()), static_cast<unsigned>(read_result.GetDescription()));
            break;
        }
        if (!has_line) {
            break;
        }

        if (line.is_too_long) {
            LogLine("Файл %s, строка %u: запись пропущена (строка длиннее 255 символов)", path, static_cast<unsigned>(line.number));
            continue;
        }

        /* Убирает комментарий: всё от решётки до конца строки. */
        if (char *comment = std::strchr(line.text, '#'); comment != nullptr) {
            *comment = '\0';
        }
        char *entry = Trim(line.text);
        if (*entry == '\0') {
            continue;
        }

        if (std::strcmp(entry, ApplicationsKeyword) == 0) {
            m_allow_applications = true;
            continue;
        }

        ncm::ProgramId program_id{};
        if (!TryParseProgramId(entry, std::addressof(program_id))) {
            LogLine("Файл %s, строка %u: запись пропущена (%s)", path, static_cast<unsigned>(line.number), BadEntryReason);
            continue;
        }

        if (m_program_id_count >= ProgramIdCountMax) {
            /* О превышении предела сообщаем один раз, чтобы не заполнять лог. */
            if (!limit_logged) {
                limit_logged = true;
                LogLine("Файл %s, строка %u: запись пропущена (%s)", path, static_cast<unsigned>(line.number), LimitReason);
            }
            continue;
        }

        m_program_ids[m_program_id_count++] = program_id;
    }

    LogLine("Список процессов: перехватываются %u идентификаторов, игры %s",
            static_cast<unsigned>(m_program_id_count), m_allow_applications ? "перехватываются" : "не перехватываются");
}

/* Диагностические файлы читаются рядом с остальной конфигурацией. Подробный режим включается файлом
   log-all-queries.flag, трассировка команд файла log-commands.flag. */
void ProcessFilter::LoadLogMode() {
    char path[0x80];
    util::SNPrintf(path, sizeof(path), "%s:/atmosphere/config/runx-module/log-all-queries.flag", ams::fs::impl::SdCardFileSystemMountName);

    fs::FileHandle handle;
    Result result = fs::OpenFile(std::addressof(handle), path, fs::OpenMode_Read);
    if (R_SUCCEEDED(result)) {
        fs::CloseFile(handle);
        m_log_all_queries = true;

        SetLogAllMitmDecisions(true);
        LogLine("Подробный режим: в лог пишется каждый вопрос диспетчера служб");
    }

    util::SNPrintf(path, sizeof(path), "%s:/atmosphere/config/runx-module/log-commands.flag", ams::fs::impl::SdCardFileSystemMountName);
    result = fs::OpenFile(std::addressof(handle), path, fs::OpenMode_Read);
    if (R_SUCCEEDED(result)) {
        fs::CloseFile(handle);
        SetLogCommands(true);
        LogLine("Трассировка команд: в лог пишется каждая команда клиента объектам модуля");
    }
}

bool ProcessFilter::ShouldMitm(ncm::ProgramId program_id) const {
    if (m_allow_applications && ncm::IsApplicationId(program_id)) {
        return true;
    }

    for (size_t i = 0; i < m_program_id_count; i++) {
        if (m_program_ids[i].value == program_id.value) {
            return true;
        }
    }

    return false;
}

}
