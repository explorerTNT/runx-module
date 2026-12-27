/* Файлы на карте памяти: реализация. */
#include "runx_link_store.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <thread>

namespace runx::link {

    namespace {

        constexpr const char *ModuleLogPath         = "sdmc:/atmosphere/logs/runx-module.log";
        constexpr const char *ModuleLogPreviousPath = "sdmc:/atmosphere/logs/runx-module.log.1";
        constexpr const char *StartedMarker         = "Модуль RunX ";
        constexpr const char *StartedSuffix         = " запущен";
        constexpr const char *DisabledMarker        = "аренда исчерпана";
        constexpr const char *DisabledMarker2       = "модуль выключен";
        constexpr const char *RefreshMarker         = "Код привязки обновлён без перезагрузки";

        constexpr int ReadAttempts    = 6;   /* попыток прочитать файл, пока он занят */
        constexpr int ReadRetryDelayMs = 40;  /* пауза между попытками */

        /* Одна попытка чтения: как раньше, без повтора. */
        std::string ReadFileOnce(const char *path, size_t limit) {
            std::string out;
            FILE *file = std::fopen(path, "rb");
            if (file == nullptr) {
                return out;
            }
            char buffer[16384];
            while (out.size() < limit) {
                const size_t part = std::fread(buffer, 1, sizeof(buffer), file);
                if (part == 0) {
                    break;
                }
                out.append(buffer, part);
            }
            std::fclose(file);
            if (out.size() > limit) {
                out.resize(limit);
            }
            return out;
        }

        /* Читает файл целиком, не больше limit байт. Модуль открывает свой журнал на время записи, и
           файловая система консоли не даёт открыть занятый файл на чтение. Одна неудачная попытка
           превращалась на экране в «модуль не найден», поэтому чтение повторяется. По-настоящему
           пустой файл обходится шестью короткими паузами. */
        std::string ReadFile(const char *path, size_t limit) {
            std::string out;
            for (int attempt = 0; attempt < ReadAttempts && out.empty(); ++attempt) {
                if (attempt > 0) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(ReadRetryDelayMs));
                }
                out = ReadFileOnce(path, limit);
            }
            return out;
        }

        /* Оба журнала модуля по порядку: старый, затем текущий. */
        std::string ReadModuleLogs() {
            std::string logs = ReadFile(ModuleLogPreviousPath, 1024 * 1024);
            logs += ReadFile(ModuleLogPath, 1024 * 1024);
            return logs;
        }

        size_t CountMarker(const std::string &logs, const char *marker) {
            size_t count = 0;
            for (size_t position = logs.find(marker); position != std::string::npos; position = logs.find(marker, position + 1)) {
                count++;
            }
            return count;
        }

        bool VersionAtLeast(const std::string &version, int major, int minor, int micro) {
            int parsed[3] = {0, 0, 0};
            if (std::sscanf(version.c_str(), "%d.%d.%d", &parsed[0], &parsed[1], &parsed[2]) != 3) {
                return false;
            }
            if (parsed[0] != major) {
                return parsed[0] > major;
            }
            if (parsed[1] != minor) {
                return parsed[1] > minor;
            }
            return parsed[2] >= micro;
        }

    }

    bool ModuleState::Refreshes() const {
        return found && VersionAtLeast(version, 0, 2, 21);
    }

    ModuleState ReadModuleState() {
        ModuleState state;
        const std::string logs = ReadModuleLogs();

        size_t last_started  = std::string::npos;
        size_t last_disabled = std::string::npos;
        for (size_t position = logs.find(StartedMarker); position != std::string::npos; position = logs.find(StartedMarker, position + 1)) {
            const size_t version_begin = position + std::strlen(StartedMarker);
            const size_t suffix        = logs.find(StartedSuffix, version_begin);
            if (suffix == std::string::npos || suffix - version_begin > 16) {
                continue;
            }
            last_started = position;
            state.version = logs.substr(version_begin, suffix - version_begin);
        }
        last_disabled = std::max(logs.rfind(DisabledMarker), logs.rfind(DisabledMarker2));

        if (last_started == std::string::npos && last_disabled == std::string::npos) {
            return state;
        }
        state.found   = true;
        /* Модуль включён, если запись о запуске есть и она позже записи о выключении. Записи о выключении
           может не быть вовсе (обычный случай): npos нельзя сравнивать с позицией как с числом, иначе
           любая обычная загрузка считалась выключенной. Проверено на компьютере 27 декабря 2026. */
        state.enabled = last_started != std::string::npos && (last_disabled == std::string::npos || last_started > last_disabled);
        return state;
    }

    bool WriteCode(const std::string &code, std::string &failure) {
        failure.clear();
        ::mkdir(CodeDirectory, 0777);

        const std::string temporary = std::string(CodePath) + ".tmp";
        FILE *file = std::fopen(temporary.c_str(), "wb");
        if (file == nullptr) {
            failure = "Не удалось открыть файл кода на карте памяти для записи.";
            return false;
        }
        const bool written = std::fwrite(code.data(), 1, code.size(), file) == code.size()
            && std::fwrite("\n", 1, 1, file) == 1;
        const bool closed  = std::fclose(file) == 0;
        if (!written || !closed) {
            std::remove(temporary.c_str());
            failure = "Код не записался на карту памяти целиком.";
            return false;
        }
        if (std::rename(temporary.c_str(), CodePath) != 0) {
            // Файловая система карты памяти отвергает переименование поверх существующего файла.
            // Прежний код после нового входа недействителен, поэтому файл удаляется и попытка повторяется,
            // как это делает модуль для файла аренды.
            std::remove(CodePath);
            if (std::rename(temporary.c_str(), CodePath) != 0) {
                std::remove(temporary.c_str());
                failure = "Не удалось заменить файл кода на карте памяти.";
                return false;
            }
        }
        return true;
    }

    bool WaitForCodePickup(int timeout_ms) {
        const size_t before = CountMarker(ReadModuleLogs(), RefreshMarker);
        for (int waited = 0; waited < timeout_ms; waited += 250) {
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
            if (CountMarker(ReadModuleLogs(), RefreshMarker) > before) {
                return true;
            }
        }
        return false;
    }

}
