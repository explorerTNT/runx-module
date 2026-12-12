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
#pragma once
#include <vapours.hpp>
#include "runx_config_line_reader.hpp"

namespace ams::runx {

    constexpr size_t ProgramIdCountMax = 64;

    /* Запись в файле списка: перехватывать любую игру, но не системные процессы. */
    constexpr const char *ApplicationsKeyword = "applications";

    /* Список процессов, которые модуль перехватывает. Остальные процессы получают настоящую службу напрямую. */
    class ProcessFilter {
        public:
            /* Читает processes.txt с карты памяти. Если файла нет, перехватываются только игры. */
            void Load();

            bool ShouldMitm(ncm::ProgramId program_id) const;

            /* Подробный режим: писать в лог каждый вопрос диспетчера, а не только положительные решения. */
            bool ShouldLogAllQueries() const { return m_log_all_queries; }

        private:
            void LoadLogMode();

            ncm::ProgramId m_program_ids[ProgramIdCountMax]{};
            size_t m_program_id_count = 0;
            bool m_allow_applications = true;
            bool m_log_all_queries = false;
    };

    extern ProcessFilter g_process_filter;
}
