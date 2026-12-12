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
#include "runx_log.hpp"
#include <stratosphere.hpp>

namespace ams::diag::impl {
void ReplaceDefaultLogObserver(LogObserver observer);
void ResetDefaultLogObserver();
} // namespace ams::diag::impl

namespace ams::runx {
namespace {

constexpr size_t LogPathLengthMax = 0x80;
constexpr s64 LogFileSizeMax = 512_KB;

/* Строка с именем до 255 символов и пояснением укладывается в эти размеры. */
constexpr size_t LogLineLengthMax = 1024;
constexpr size_t LogNoteLengthMax = 640;

/* Файл лога на карте памяти. Записи дописываются в конец, при превышении размера файл переименовывается. */
class LogFile {
    private:
        fs::FileHandle m_handle{};
        s64 m_offset = 0;
        bool m_is_open = false;
        char m_path[LogPathLengthMax]{};
        char m_rotated_path[LogPathLengthMax]{};
        os::SdkMutex m_mutex;
    public:
        constexpr LogFile() = default;

        Result Open() {
            char directory[LogPathLengthMax];
            util::SNPrintf(directory, sizeof(directory), "%s:/atmosphere/logs", ams::fs::impl::SdCardFileSystemMountName);
            util::SNPrintf(m_path, sizeof(m_path), "%s:/atmosphere/logs/runx-module.log", ams::fs::impl::SdCardFileSystemMountName);
            util::SNPrintf(m_rotated_path, sizeof(m_rotated_path), "%s:/atmosphere/logs/runx-module.log.1", ams::fs::impl::SdCardFileSystemMountName);

            /* Каталог логов создаётся, если его ещё нет. */
            bool directory_exists = false;
            R_TRY(fs::HasDirectory(std::addressof(directory_exists), directory));
            if (!directory_exists) {
                R_TRY(fs::CreateDirectory(directory));
            }

            R_TRY(this->Reopen());

            /* Записи нового запуска отделяются от предыдущих пустой строкой. */
            if (m_offset > 0) {
                this->Write("\n", 1);
            }

            R_SUCCEED();
        }

        void Close() {
            if (m_is_open) {
                fs::CloseFile(m_handle);
                m_is_open = false;
            }
        }

        /* Дописывает данные. При ошибке записи данные теряются, работа модуля продолжается. */
        void Write(const void *data, size_t size) {
            std::scoped_lock lk(m_mutex);

            if (!m_is_open) {
                return;
            }

            if (m_offset + static_cast<s64>(size) > LogFileSizeMax) {
                /* Если ротация не удалась, запись продолжается в прежний файл: предельный размер при этом не выдерживается. */
                if (R_FAILED(this->Rotate())) {
                    const auto reopen_result = this->Reopen();
                    AMS_UNUSED(reopen_result);
                }
            }

            if (!m_is_open) {
                return;
            }

            if (R_SUCCEEDED(fs::WriteFile(m_handle, m_offset, data, size, fs::WriteOption::Flush))) {
                m_offset += static_cast<s64>(size);
            }
        }
    private:
        /* Открывает файл лога, создавая его при необходимости. Запись продолжается с конца файла. */
        Result Reopen() {
            const auto create_result = fs::CreateFile(m_path, 0);
            if (R_FAILED(create_result) && !fs::ResultPathAlreadyExists::Includes(create_result)) {
                R_RETURN(create_result);
            }

            R_TRY(fs::OpenFile(std::addressof(m_handle), m_path, fs::OpenMode_All));
            ON_SCOPE_EXIT { if (!m_is_open) { fs::CloseFile(m_handle); } };

            R_TRY(fs::GetFileSize(std::addressof(m_offset), m_handle));
            m_is_open = true;

            R_SUCCEED();
        }

        /* Текущий файл становится резервной копией, записи начинаются в новом файле. */
        Result Rotate() {
            this->Close();

            /* Прежняя резервная копия больше не нужна. */
            const auto delete_result = fs::DeleteFile(m_rotated_path);
            if (R_FAILED(delete_result) && !fs::ResultPathNotFound::Includes(delete_result)) {
                R_RETURN(delete_result);
            }

            R_TRY(fs::RenameFile(m_path, m_rotated_path));
            R_TRY(fs::CreateFile(m_path, 0));
            R_TRY(fs::OpenFile(std::addressof(m_handle), m_path, fs::OpenMode_All));

            m_offset = 0;
            m_is_open = true;
            R_SUCCEED();
        }
};

constinit LogFile g_log_file;

/* Наблюдатель AMS_LOG: сообщения дописываются в файл лога. */
void FileLogObserver(const diag::LogMetaData &meta, const diag::LogBody &body, void *) {
    AMS_UNUSED(meta);
    g_log_file.Write(body.message, body.message_size);
}

}

void InitializeLog() {
    /* Без файла лога модуль продолжает работу, но ничего не записывает. */
    if (R_SUCCEEDED(g_log_file.Open())) {
        diag::impl::ReplaceDefaultLogObserver(FileLogObserver);
    }
}

void FinalizeLog() {
    diag::impl::ResetDefaultLogObserver();
    g_log_file.Close();
}

void LogLine(const char *format, ...) {
    char line[LogLineLengthMax];

    /* Время с момента запуска консоли в миллисекундах. */
    const auto uptime_ms = os::GetSystemTick().ToTimeSpan().GetMilliSeconds();
    util::SNPrintf(line, sizeof(line), "[%llu мс] ", static_cast<unsigned long long>(uptime_ms));
    const size_t prefix_length = static_cast<size_t>(util::Strnlen(line, static_cast<int>(sizeof(line))));

    std::va_list vl;
    va_start(vl, format);
    util::VSNPrintf(line + prefix_length, sizeof(line) - prefix_length, format, vl);
    va_end(vl);

    /* Каждая запись заканчивается переводом строки. */
    size_t length = static_cast<size_t>(util::Strnlen(line, static_cast<int>(LogLineLengthMax)));
    if (length + 1 < LogLineLengthMax) {
        line[length++] = '\n';
    }

    /* Строка передаётся наблюдателям журнала Atmosphere тем же каналом, что и AMS_LOG. */
    AMS_PUT(line, length);
}

void LogConnectionLine(u64 program_id, const char *host, const char *format, ...) {
    char note[LogNoteLengthMax];

    std::va_list vl;
    va_start(vl, format);
    util::VSNPrintf(note, sizeof(note), format, vl);
    va_end(vl);

    LogLine("Процесс %016lx, имя %s: %s", static_cast<unsigned long>(program_id), host, note);
}

void CopyForLog(char *dst, size_t dst_size, const char *src, size_t src_size) {
    if (dst_size == 0) {
        return;
    }

    const size_t size = std::min(src_size, dst_size - 1);
    for (size_t i = 0; i < size; i++) {
        const auto c = static_cast<unsigned char>(src[i]);
        dst[i] = (0x20 <= c && c <= 0x7E) ? static_cast<char>(c) : '?';
    }
    dst[size] = '\0';
}
}
