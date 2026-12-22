#include "runx_link_code_file.hpp"
#include "runx_log.hpp"
#include <atomic>
#include <stratosphere.hpp>

namespace ams::runx {

    namespace link_code {

        Code g_link_code{};

        namespace {

            /* Код, переводы строки вокруг него и небольшой запас: файл длиннее не разбирается. */
            constexpr size_t FileLengthMax = CodeLengthMax + 64;

            constexpr const char *PathFormat = "%s:/atmosphere/config/runx-module/link-code.txt";
            constexpr const char *PathLog    = "atmosphere/config/runx-module/link-code.txt";

            /* Поток перечитывания проверяет файл несколько раз в секунду: программа привязки сообщает о готовности
               сразу, и пользователю не нужно ждать. */
            constexpr TimeSpan RefreshPeriod    = TimeSpan::FromSeconds(2);
            constexpr size_t   RefreshStackSize = 0x4000;

            alignas(os::ThreadStackAlignment) constinit u8 g_refresh_stack[RefreshStackSize];
            constinit os::ThreadType g_refresh_thread;
            constinit std::atomic<bool> g_refresh_thread_started{false};

            /* Охраняет g_link_code: пишут запуск и поток перечитывания, читают обработчики запросов. */
            constinit os::Mutex g_code_mutex(false);

            enum class ReadOutcome {
                Missing,   /* Файла нет. */
                Failed,    /* Не удалось открыть или прочитать. */
                Oversized, /* Длиннее допустимого. */
                Done,      /* Файл прочитан целиком. */
            };

            /* Читает файл в data, не больше FileLengthMax + 1 байта: на байт больше допустимого, чтобы заметить
               лишние данные. При Failed причина возвращается в failure. */
            ReadOutcome ReadFile(char *data, size_t &size, Result &failure) {
                size = 0;

                char path[0x80];
                util::SNPrintf(path, sizeof(path), PathFormat, ams::fs::impl::SdCardFileSystemMountName);

                fs::FileHandle handle;
                const Result open_result = fs::OpenFile(std::addressof(handle), path, fs::OpenMode_Read);
                if (R_FAILED(open_result)) {
                    failure = open_result;
                    return fs::ResultPathNotFound::Includes(open_result) ? ReadOutcome::Missing : ReadOutcome::Failed;
                }
                ON_SCOPE_EXIT { fs::CloseFile(handle); };

                const Result read_result = fs::ReadFile(std::addressof(size), handle, 0, data, FileLengthMax + 1);
                if (R_FAILED(read_result)) {
                    failure = read_result;
                    return ReadOutcome::Failed;
                }
                return size > FileLengthMax ? ReadOutcome::Oversized : ReadOutcome::Done;
            }

            /* Пишет причину, по которой код не задан. Вызывается только при запуске. */
            void LogMissing(ReadOutcome outcome, const Result &failure) {
                switch (outcome) {
                    case ReadOutcome::Missing:
                        LogLine("Файл %s не найден: код привязки не задан, ответ апплета привязки не заменяется", PathLog);
                        break;
                    case ReadOutcome::Failed:
                        LogLine("Не удалось прочитать %s: ошибка %u-%u. Код привязки считается незаданным",
                                PathLog, static_cast<unsigned>(failure.GetModule()), static_cast<unsigned>(failure.GetDescription()));
                        break;
                    case ReadOutcome::Oversized:
                        LogLine("Файл %s длиннее %u байт и не разбирается: код привязки считается незаданным",
                                PathLog, static_cast<unsigned>(FileLengthMax));
                        break;
                    case ReadOutcome::Done:
                        break;
                }
            }

            /* Разбирает прочитанный файл в candidate. Возвращает true, если файл разобран в код. */
            bool ParseInto(const char *data, size_t size, Code &candidate, Decision &decision) {
                candidate        = Code{};
                decision         = Parse(data, size, candidate.text);
                candidate.length = decision.length;
                return decision.verdict == Verdict::Accepted;
            }

            /* Перечитывает файл и заменяет код, если он изменился. Ошибки чтения в журнал не пишутся: файл может
               быть в этот момент занят программой привязки. Неподходящее содержимое сбрасывает код, чтобы ответ
               апплета не подменялся старым кодом. */
            void Refresh() {
                char data[FileLengthMax + 1];
                size_t size      = 0;
                Result failure   = ResultSuccess();
                const ReadOutcome outcome = ReadFile(data, size, failure);
                if (outcome != ReadOutcome::Done) {
                    return;
                }

                Code candidate{};
                Decision decision{};
                const bool accepted = ParseInto(data, size, candidate, decision);

                std::scoped_lock lk(g_code_mutex);
                if (!accepted) {
                    if (g_link_code.present) {
                        g_link_code = Code{};
                        LogLine("Файл %s очищен, удалён или не разбирается: код привязки сброшен без перезагрузки, ответ апплета привязки не заменяется", PathLog);
                    }
                    return;
                }

                const bool same = g_link_code.present
                    && g_link_code.length == candidate.length
                    && std::memcmp(g_link_code.text, candidate.text, candidate.length + 1) == 0;
                if (same) {
                    return;
                }

                g_link_code = candidate;
                g_link_code.present = true;
                LogLine("Код привязки обновлён без перезагрузки: %u знаков (сам код не записывается). Ответ апплета привязки заменяется успешным адресом возврата",
                        static_cast<unsigned>(g_link_code.length));
            }

            void RefreshThreadMain(void *) {
                while (true) {
                    os::SleepThread(RefreshPeriod);
                    Refresh();
                }
            }

        }

        void Load() {
            std::scoped_lock lk(g_code_mutex);
            g_link_code = Code{};

            char data[FileLengthMax + 1];
            size_t size    = 0;
            Result failure = ResultSuccess();
            const ReadOutcome outcome = ReadFile(data, size, failure);
            if (outcome != ReadOutcome::Done) {
                LogMissing(outcome, failure);
                return;
            }

            Code candidate{};
            Decision decision{};
            if (ParseInto(data, size, candidate, decision)) {
                g_link_code        = candidate;
                g_link_code.present = true;
                LogLine("Код привязки задан: %u знаков (сам код не записывается). Ответ апплета привязки заменяется успешным адресом возврата",
                        static_cast<unsigned>(g_link_code.length));
                return;
            }

            if (decision.verdict == Verdict::None) {
                LogLine("Файл %s пуст: код привязки не задан, ответ апплета привязки не заменяется", PathLog);
            } else {
                LogLine("Файл %s не разобран: недопустимый знак или текст со смещения %u. Код привязки считается незаданным",
                        PathLog, static_cast<unsigned>(decision.bad_offset));
            }
        }

        Result StartRefreshThread() {
            if (g_refresh_thread_started.load(std::memory_order_acquire)) {
                R_SUCCEED();
            }

            const s32 priority = os::GetThreadCurrentPriority(os::GetCurrentThread());
            const Result result = os::CreateThread(
                std::addressof(g_refresh_thread), RefreshThreadMain, nullptr, g_refresh_stack, sizeof(g_refresh_stack), priority);
            if (R_FAILED(result)) {
                return result;
            }

            os::SetThreadNamePointer(std::addressof(g_refresh_thread), "runx_module.LinkCode");
            g_refresh_thread_started.store(true, std::memory_order_release);
            os::StartThread(std::addressof(g_refresh_thread));
            R_SUCCEED();
        }

        Code Snapshot() {
            std::scoped_lock lk(g_code_mutex);
            return g_link_code;
        }

        bool IsPresent() {
            std::scoped_lock lk(g_code_mutex);
            return g_link_code.present;
        }

    }

}
