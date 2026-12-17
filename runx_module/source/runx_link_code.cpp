/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License, version 2, as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#include "runx_link_code_file.hpp"
#include "runx_log.hpp"

namespace ams::runx {

    namespace link_code {

        Code g_link_code{};

        namespace {

            /* Код, переводы строки вокруг него и небольшой запас: файл длиннее не разбирается. */
            constexpr size_t FileLengthMax = CodeLengthMax + 64;

            constexpr const char *PathFormat = "%s:/atmosphere/config/runx-module/link-code.txt";
            constexpr const char *PathLog    = "atmosphere/config/runx-module/link-code.txt";

        }

        void Load() {
            g_link_code = Code{};

            char path[0x80];
            util::SNPrintf(path, sizeof(path), PathFormat, ams::fs::impl::SdCardFileSystemMountName);

            fs::FileHandle handle;
            const Result open_result = fs::OpenFile(std::addressof(handle), path, fs::OpenMode_Read);
            if (R_FAILED(open_result)) {
                if (fs::ResultPathNotFound::Includes(open_result)) {
                    LogLine("Файл %s не найден: код привязки не задан, ответ апплета привязки не заменяется", PathLog);
                } else {
                    LogLine("Не удалось открыть %s: ошибка %u-%u. Код привязки считается незаданным",
                            PathLog, static_cast<unsigned>(open_result.GetModule()), static_cast<unsigned>(open_result.GetDescription()));
                }
                return;
            }
            ON_SCOPE_EXIT { fs::CloseFile(handle); };

            /* Читается на байт больше допустимого, чтобы заметить лишние данные. */
            char data[FileLengthMax + 1];
            size_t read_size = 0;
            const Result read_result = fs::ReadFile(std::addressof(read_size), handle, 0, data, sizeof(data));
            if (R_FAILED(read_result)) {
                LogLine("Не удалось прочитать %s: ошибка %u-%u. Код привязки считается незаданным",
                        PathLog, static_cast<unsigned>(read_result.GetModule()), static_cast<unsigned>(read_result.GetDescription()));
                return;
            }
            if (read_size > FileLengthMax) {
                LogLine("Файл %s длиннее %u байт и не разбирается: код привязки считается незаданным",
                        PathLog, static_cast<unsigned>(FileLengthMax));
                return;
            }

            const Decision decision = Parse(data, read_size, g_link_code.text);
            switch (decision.verdict) {
                case Verdict::None:
                    g_link_code.text[0] = '\0';
                    LogLine("Файл %s пуст: код привязки не задан, ответ апплета привязки не заменяется", PathLog);
                    break;
                case Verdict::Accepted:
                    g_link_code.present = true;
                    g_link_code.length  = decision.length;
                    LogLine("Код привязки задан: %u знаков (сам код не записывается). Ответ апплета привязки заменяется успешным адресом возврата",
                            static_cast<unsigned>(decision.length));
                    break;
                case Verdict::Invalid:
                    g_link_code.text[0] = '\0';
                    LogLine("Файл %s не разобран: недопустимый знак или текст со смещения %u. Код привязки считается незаданным",
                            PathLog, static_cast<unsigned>(decision.bad_offset));
                    break;
                AMS_UNREACHABLE_DEFAULT_CASE();
            }
        }

    }

}
