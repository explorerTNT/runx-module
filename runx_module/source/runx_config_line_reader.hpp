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
#include <stratosphere.hpp>

namespace ams::runx {

    /* Максимальная длина строки файла конфигурации без завершающего нуля. */
    constexpr size_t ConfigLineLengthMax = 255;

    struct ConfigLine {
        char text[ConfigLineLengthMax + 1];
        size_t number;     /* Номер строки в файле, отсчёт с единицы. */
        bool is_too_long;  /* Строка обрезана, остаток прочитан и пропущен. */
    };

    /* Построчное чтение небольшого текстового файла с карты памяти. */
    class ConfigLineReader {
        public:
            Result Open(const char *path);
            void Close();

            /* Возвращает false в out_has_line, когда строки закончились. */
            Result Next(ConfigLine &out_line, bool *out_has_line);
        private:
            Result Fill(bool *out_has_data);
        private:
            fs::FileHandle m_handle{};
            s64 m_file_offset = 0;
            size_t m_buffer_size = 0;
            size_t m_buffer_position = 0;
            size_t m_line_count = 0;
            bool m_is_open = false;
            char m_buffer[512];
    };
}
