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
#include "runx_config_line_reader.hpp"
#include <stratosphere.hpp>

namespace ams::runx {

Result ConfigLineReader::Open(const char *path) {
    R_TRY(fs::OpenFile(std::addressof(m_handle), path, fs::OpenMode_Read));
    m_is_open = true;
    R_SUCCEED();
}

void ConfigLineReader::Close() {
    if (m_is_open) {
        fs::CloseFile(m_handle);
        m_is_open = false;
    }
}

Result ConfigLineReader::Fill(bool *out_has_data) {
    const bool is_first_read = (m_file_offset == 0);

    size_t read_size = 0;
    R_TRY(fs::ReadFile(std::addressof(read_size), m_handle, m_file_offset, m_buffer, sizeof(m_buffer)));
    m_file_offset += static_cast<s64>(read_size);
    m_buffer_size = read_size;
    m_buffer_position = 0;

    /* Файл в кодировке UTF-8 может начинаться с метки BOM. Метка не является частью первой строки. */
    if (is_first_read && read_size >= 3 &&
        static_cast<unsigned char>(m_buffer[0]) == 0xEF &&
        static_cast<unsigned char>(m_buffer[1]) == 0xBB &&
        static_cast<unsigned char>(m_buffer[2]) == 0xBF) {
        m_buffer_position = 3;
    }

    *out_has_data = (m_buffer_position < m_buffer_size);
    R_SUCCEED();
}

Result ConfigLineReader::Next(ConfigLine &out_line, bool *out_has_line) {
    *out_has_line = false;
    out_line.is_too_long = false;

    size_t length = 0;
    bool has_line = false;

    while (true) {
        if (m_buffer_position >= m_buffer_size) {
            bool has_data = false;
            R_TRY(this->Fill(std::addressof(has_data)));
            if (!has_data) {
                /* Конец файла. Последняя строка может быть без перевода строки. */
                has_line = (length > 0 || out_line.is_too_long);
                break;
            }
        }

        const char c = m_buffer[m_buffer_position++];
        if (c == '\n') {
            has_line = true;
            break;
        }

        /* Возврат каретки пропускается: файл мог быть сохранён с переводами строк Windows. */
        if (c == '\r') {
            continue;
        }

        if (length + 1 < sizeof(out_line.text)) {
            out_line.text[length++] = c;
        } else {
            out_line.is_too_long = true;
        }
    }

    out_line.text[length] = '\0';

    if (has_line) {
        m_line_count++;
        out_line.number = m_line_count;
    }

    *out_has_line = has_line;
    R_SUCCEED();
}

}
