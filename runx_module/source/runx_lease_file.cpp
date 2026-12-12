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
#include "runx_lease_file.hpp"
#include "runx_results.hpp"
#include <stratosphere.hpp>

namespace ams::runx {
namespace {

constexpr size_t ConfigPathLengthMax = 0x80;

/* Файл аренды и временный файл, через который он заменяется. */
constexpr const char * const EnableFilePathFormat     = "%s:/atmosphere/config/runx-module/enable.txt";
constexpr const char * const EnableFileTempPathFormat = "%s:/atmosphere/config/runx-module/enable.txt.tmp";

/* Записанное значение не длиннее трёх цифр и перевода строки. */
constexpr size_t EnableFileContentLengthMax = 8;

/* Допустимый файл занимает несколько байт: число и, возможно, комментарий. */
constexpr size_t EnableFileReadSizeMax = 0x100;

void MakePath(char *path, size_t path_size, const char *path_format) {
    util::SNPrintf(path, path_size, path_format, ams::fs::impl::SdCardFileSystemMountName);
}

/* Проверяет, что файл содержит ровно ожидаемые данные и ничего сверх них. */
Result VerifyFile(const char *path, const char *expected, size_t expected_size) {
    fs::FileHandle handle;
    R_TRY(fs::OpenFile(std::addressof(handle), path, fs::OpenMode_Read));
    ON_SCOPE_EXIT { fs::CloseFile(handle); };

    /* Читается на байт больше ожидаемого, чтобы заметить лишние данные. */
    char data[EnableFileContentLengthMax + 1];
    size_t read_size = 0;
    R_TRY(fs::ReadFile(std::addressof(read_size), handle, 0, data, expected_size + 1));

    const bool same = read_size == expected_size && std::memcmp(data, expected, expected_size) == 0;
    R_UNLESS(same, runx::ResultEnableFileUnverified());

    R_SUCCEED();
}

}

Result ReadEnableFile(lease::Decision *out) {
    char path[ConfigPathLengthMax];
    MakePath(path, sizeof(path), EnableFilePathFormat);

    fs::FileHandle handle;
    R_TRY(fs::OpenFile(std::addressof(handle), path, fs::OpenMode_Read));
    ON_SCOPE_EXIT { fs::CloseFile(handle); };

    char data[EnableFileReadSizeMax];
    size_t read_size = 0;
    R_TRY(fs::ReadFile(std::addressof(read_size), handle, 0, data, sizeof(data)));

    /* Файл длиннее допустимого считается повреждённым: остаток не читается и решение по нему не принимается. */
    if (read_size == sizeof(data)) {
        *out = lease::Decision{lease::Verdict::NotANumber, 0};
        R_SUCCEED();
    }

    *out = lease::Decide(data, read_size);
    R_SUCCEED();
}

Result WriteEnableFile(unsigned boots) {
    char path[ConfigPathLengthMax];
    char temp_path[ConfigPathLengthMax];
    MakePath(path, sizeof(path), EnableFilePathFormat);
    MakePath(temp_path, sizeof(temp_path), EnableFileTempPathFormat);

    char content[EnableFileContentLengthMax];
    util::SNPrintf(content, sizeof(content), "%u\n", boots);
    const size_t content_size = static_cast<size_t>(util::Strlen(content));

    /* Новое значение сначала пишется во временный файл с записью на карту памяти и проверяется чтением. */
    /* Остаток прежней незавершённой записи не мешает: временный файл создаётся заново. */
    const Result delete_result = fs::DeleteFile(temp_path);
    if (R_FAILED(delete_result) && !fs::ResultPathNotFound::Includes(delete_result)) {
        R_RETURN(delete_result);
    }
    R_TRY(fs::CreateFile(temp_path, 0));
    {
        fs::FileHandle handle;
        R_TRY(fs::OpenFile(std::addressof(handle), temp_path, fs::OpenMode_All));
        ON_SCOPE_EXIT { fs::CloseFile(handle); };
        R_TRY(fs::WriteFile(handle, 0, content, content_size, fs::WriteOption::Flush));
    }
    R_TRY(VerifyFile(temp_path, content, content_size));

    /* Времененный файл заменяет файл аренды целиком одним переименованием. На карте памяти это самая атомарная
       замена, которую даёт Atmosphère. Если файловая система не заменяет существующий файл, старый файл удаляется
       и переименование повторяется. При потере питания в этом промежутке файл аренды пропадает, и модуль остаётся
       выключенным. */
    if (R_FAILED(fs::RenameFile(temp_path, path))) {
        R_TRY(fs::DeleteFile(path));
        R_TRY(fs::RenameFile(temp_path, path));
    }

    /* Файл читается ещё раз: если на месте аренды не то, что было записано, модуль в этой загрузке не включается. */
    R_TRY(VerifyFile(path, content, content_size));

    R_SUCCEED();
}

}
