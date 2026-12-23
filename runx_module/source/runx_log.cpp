/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
 * PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#include "runx_log.hpp"
#include "runx_log_udp.hpp"
#include <atomic>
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

/* Файл лога на карте памяти. Записи дописываются в конец, при превышении размера файл переименовывается.
   Пока работает поток журнала, с файлом работает только он, поэтому блокировка не нужна: остальные потоки
   пишут только в буфер в памяти.
   Файл открывается только на время записи и сразу закрывается. Файловая система консоли не даёт открыть
   на чтение файл, который другой процесс держит открытым: пока файл был открыт всё время работы, FTP-сервер
   не мог отдать лог, и прочитать его удавалось только после перезагрузки. */
class LogFile {
    private:
        /* После стольких неудач записи подряд файловый лог выключается до конца работы модуля. */
        static constexpr size_t FailureLimit = 12;

        s64 m_offset = 0;
        bool m_is_enabled = false;
        size_t m_failures = 0; /* Неудачи записи подряд. */
        char m_path[LogPathLengthMax]{};
        char m_rotated_path[LogPathLengthMax]{};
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

            m_is_enabled = true;

            /* Записи нового запуска отделяются от предыдущих пустой строкой. Неудача этой записи считается первой в ряду. */
            if (m_offset > 0) {
                AMS_UNUSED(this->Write("\n", 1));
            }

            R_SUCCEED();
        }

        /* Выключает файловый лог: остаток буфера уходит только в системный канал отладки и по UDP. */
        void Disable() {
            m_is_enabled = false;
        }

        bool IsEnabled() const {
            return m_is_enabled;
        }

        /* Дописывает данные одним обращением к файлу. Вызывается только потоком журнала.
           Разовая неудача (карта занята записью другой программы или чтением файла) журнал
           не выключает: запись продолжается со следующим пакетом. Выключает только ряд неудач подряд. */
        Result Write(const void *data, size_t size) {
            if (!m_is_enabled) {
                R_SUCCEED();
            }

            const Result result = this->WriteData(data, size);
            if (R_FAILED(result)) {
                if (++m_failures >= FailureLimit) {
                    m_is_enabled = false;
                }
            } else {
                m_failures = 0;
            }
            R_RETURN(result);
        }
    private:
        Result WriteData(const void *data, size_t size) {
            if (m_offset + static_cast<s64>(size) > LogFileSizeMax) {
                /* Если ротация не удалась, запись продолжается в прежний файл. */
                if (R_FAILED(this->Rotate())) {
                    R_TRY(this->Reopen());
                }
            }

            R_RETURN(this->WriteToFile(data, size));
        }

        /* Открывает файл, записывает данные на карту памяти и закрывает файл. */
        Result WriteToFile(const void *data, size_t size) {
            fs::FileHandle handle;
            R_TRY(fs::OpenFile(std::addressof(handle), m_path, fs::OpenMode_All));
            ON_SCOPE_EXIT { fs::CloseFile(handle); };

            R_TRY(fs::WriteFile(handle, m_offset, data, size, fs::WriteOption::Flush));
            m_offset += static_cast<s64>(size);

            R_SUCCEED();
        }

        /* Создаёт файл лога, если его ещё нет, и узнаёт его размер. Запись продолжается с конца файла.
           Файл закрывается до возврата. */
        Result Reopen() {
            const auto create_result = fs::CreateFile(m_path, 0);
            if (R_FAILED(create_result) && !fs::ResultPathAlreadyExists::Includes(create_result)) {
                R_RETURN(create_result);
            }

            fs::FileHandle handle;
            R_TRY(fs::OpenFile(std::addressof(handle), m_path, fs::OpenMode_All));
            ON_SCOPE_EXIT { fs::CloseFile(handle); };

            R_TRY(fs::GetFileSize(std::addressof(m_offset), handle));

            R_SUCCEED();
        }

        /* Текущий файл становится резервной копией, записи начинаются в новом файле. */
        Result Rotate() {
            /* Прежняя резервная копия больше не нужна. */
            const auto delete_result = fs::DeleteFile(m_rotated_path);
            if (R_FAILED(delete_result) && !fs::ResultPathNotFound::Includes(delete_result)) {
                R_RETURN(delete_result);
            }

            R_TRY(fs::RenameFile(m_path, m_rotated_path));
            R_TRY(fs::CreateFile(m_path, 0));

            m_offset = 0;
            R_SUCCEED();
        }
};

constinit LogFile g_log_file;

/* Кольцевой буфер лога в памяти: в него все потоки модуля кладут строки, а вынимает их только поток журнала.
   Положить строку значит скопировать её в память под блокировкой, которую держат только на время копирования.
   Поэтому тот, кто пишет строку, не ждёт ни карты памяти, ни сети.
   Буфер статический и работает с момента запуска модуля: строки, написанные до старта потока журнала,
   копятся в нём и не теряются.
   Ёмкость 64 КБ: это около 60 строк наибольшей длины (1024 байта) или несколько сотен обычных строк.
   Такого запаса хватает на десятки секунд самого частого лога, пока карта памяти занята чтением.
   Больше делать не нужно: буфер входит в статическую память модуля, а она в общий лимит памяти системных
   процессов. Размер является степенью двойки: позиция в кольце вычисляется маской. */
class LogBuffer {
    private:
        static constexpr size_t Capacity     = 64_KB;
        static constexpr size_t PositionMask = Capacity - 1;
        static_assert((Capacity & (Capacity - 1)) == 0);

        /* Запись переменной длины: два байта длины и текст строки. */
        static constexpr size_t HeaderSize = sizeof(u16);
    public:
        /* Наибольшая строка, которая помещается в буфер, вместе с переводом строки. */
        static constexpr size_t RecordLengthMax = LogLineLengthMax;

        constexpr LogBuffer() = default;

        /* Кладёт строку в буфер. Возвращает false, если свободного места нет: строка теряется,
           а счётчик потерь растёт. */
        bool TryPush(const void *data, size_t size) {
            std::scoped_lock lk(m_mutex);

            const size_t record_size = HeaderSize + size;
            if (Capacity - m_used < record_size) {
                m_lost_count++;
                return false;
            }

            const u16 length = static_cast<u16>(size);
            this->CopyIn(m_write, std::addressof(length), HeaderSize);
            this->CopyIn(m_write + HeaderSize, data, size);
            m_write = (m_write + record_size) & PositionMask;
            m_used += record_size;
            return true;
        }

        /* Вынимает из буфера столько строк, сколько помещается в out: все они выводятся за один приём.
           Возвращает число байтов в out.
           out_lost получает число строк, потерянных из-за переполнения, и счётчик потерь обнуляется,
           как только в буфере снова помещается строка наибольшей длины: в этот момент в лог пишется одна строка
           о потерях. Если запрошен итог за всё время (is_final), потери выдаются независимо от свободного места. */
        size_t Pop(char *out, size_t out_size, bool is_final, u64 *out_lost) {
            std::scoped_lock lk(m_mutex);

            size_t read  = (m_write + Capacity - m_used) & PositionMask;
            size_t taken = 0;
            while (m_used >= HeaderSize) {
                u16 length = 0;
                this->CopyOut(read, std::addressof(length), HeaderSize);
                const size_t record_size = HeaderSize + length;
                if (m_used < record_size || out_size - taken < length) {
                    break;
                }

                this->CopyOut(read + HeaderSize, out + taken, length);
                read   = (read + record_size) & PositionMask;
                taken += length;
                m_used -= record_size;
            }

            *out_lost = 0;
            if (is_final || Capacity - m_used >= HeaderSize + RecordLengthMax) {
                *out_lost = m_lost_count;
                m_lost_count = 0;
            }
            return taken;
        }

        bool IsEmpty() {
            std::scoped_lock lk(m_mutex);
            return m_used == 0;
        }
    private:
        /* Копирует данные в кольцо и из кольца: запись может переходить через границу буфера. */
        void CopyIn(size_t position, const void *data, size_t size) {
            position &= PositionMask;
            const size_t first = std::min(size, Capacity - position);
            std::memcpy(m_data + position, data, first);
            if (first < size) {
                std::memcpy(m_data, static_cast<const u8 *>(data) + first, size - first);
            }
        }

        void CopyOut(size_t position, void *out, size_t size) {
            auto *out_bytes = static_cast<char *>(out);
            position &= PositionMask;
            const size_t first = std::min(size, Capacity - position);
            std::memcpy(out_bytes, m_data + position, first);
            if (first < size) {
                std::memcpy(out_bytes + first, m_data, size - first);
            }
        }
    private:
        os::SdkMutex m_mutex;
        u8 m_data[Capacity]{};
        size_t m_write = 0;   /* Позиция, с которой начинается следующая запись. */
        size_t m_used = 0;    /* Число занятых байтов. */
        u64 m_lost_count = 0; /* Потерянные строки, о которых ещё не написано в логе. */
};

constinit LogBuffer g_log_buffer;

/* Поток журнала. */

/* Строка ждёт в буфере не дольше этого времени: поток просыпается по сигналу, а таймаут страхует от пропущенного сигнала. */
constexpr TimeSpan LogLineWaitMax = TimeSpan::FromMilliSeconds(200);

/* При остановке поток сбрасывает остаток буфера не дольше этого времени: другие потоки могут писать строки
   и во время остановки. */
constexpr TimeSpan LogFlushTimeLimit = TimeSpan::FromSeconds(1);

/* Столько Main ждёт остановки потока журнала. Поток может стоять в зависшем обращении к карте памяти,
   и тогда ожидание обрывается по времени. */
constexpr TimeSpan LogStopWait = TimeSpan::FromSeconds(2);

constexpr size_t LogThreadStackSize = 0x8000;

/* Пакет: строки, вынутые из буфера за один приём. Пакет пишется в файл одним обращением. */
constexpr size_t LogBatchSize = 16_KB;
static_assert(LogBatchSize >= LogBuffer::RecordLengthMax);

/* Выставляется, когда в буфере появилась строка или когда поток журнала просят остановиться. */
os::Event g_log_event(os::EventClearMode_AutoClear);

/* Выставляется потоком журнала, когда он сбросил остаток буфера и завершается. */
os::Event g_log_done(os::EventClearMode_AutoClear);

constinit std::atomic<bool> g_log_stop_requested{false};
constinit std::atomic<bool> g_log_thread_started{false};
constinit std::atomic<bool> g_log_thread_finished{false};

/* Строкам некуда идти, кроме системного канала отладки: поток журнала не создался или уже остановился. */
constinit std::atomic<bool> g_log_direct{false};

alignas(os::ThreadStackAlignment) constinit u8 g_log_thread_stack[LogThreadStackSize];
constinit os::ThreadType g_log_thread;

/* Принадлежит потоку журнала. За пакетом закреплена ещё одна строка наибольшей длины: в неё дописывается
   строка о потерях, если пакет заполнился целиком. */
char g_log_batch[LogBatchSize + LogBuffer::RecordLengthMax];

void OutputBatch(const char *data, size_t size);
void PrintToDebug(const char *data, size_t size);

/* Форматирует строку лога: время с момента запуска консоли в миллисекундах, текст и перевод строки.
   Длинная строка обрезается так, чтобы перевод строки поместился: каждая запись в буфере заканчивается им. */
size_t FormatLogLineV(char *line, size_t line_size, const char *format, std::va_list vl) {
    /* Время с момента запуска консоли в миллисекундах. */
    const auto uptime_ms = os::GetSystemTick().ToTimeSpan().GetMilliSeconds();
    util::SNPrintf(line, line_size, "[%llu мс] ", static_cast<unsigned long long>(uptime_ms));
    const size_t prefix_length = static_cast<size_t>(util::Strnlen(line, static_cast<int>(line_size)));

    util::VSNPrintf(line + prefix_length, line_size - prefix_length, format, vl);

    size_t length = static_cast<size_t>(util::Strnlen(line, static_cast<int>(line_size)));
    if (length + 1 >= line_size) {
        length = line_size - 1;
    }
    line[length++] = '\n';

    return length;
}

size_t FormatLogLine(char *line, size_t line_size, const char *format, ...) __attribute__((format(printf, 3, 4)));

size_t FormatLogLine(char *line, size_t line_size, const char *format, ...) {
    std::va_list vl;
    va_start(vl, format);
    const size_t length = FormatLogLineV(line, line_size, format, vl);
    va_end(vl);

    return length;
}

/* Принадлежит потоку журнала: true, пока строка от имени потока выводится. Строка о неудаче записи
   не должна порождать новую попытку записи и новую строку о неудаче. */
bool g_in_thread_line = false;

/* Строка от имени потока журнала: идёт в вывод напрямую, минуя буфер, чтобы не зависеть от свободного места в нём. */
void LogThreadLine(const char *format, ...) __attribute__((format(printf, 1, 2)));

void LogThreadLine(const char *format, ...) {
    char line[LogLineLengthMax];

    std::va_list vl;
    va_start(vl, format);
    const size_t length = FormatLogLineV(line, sizeof(line), format, vl);
    va_end(vl);

    if (g_in_thread_line) {
        /* Строка о строке: только в системный канал отладки, по UDP она уже не нужна. */
        PrintToDebug(line, length);
        return;
    }

    g_in_thread_line = true;
    OutputBatch(line, length);
    g_in_thread_line = false;
}

/* Выводит строку в системный канал отладки. Результат не проверяется: другого пути для строки нет. */
void PrintToDebug(const char *data, size_t size) {
    const Result result = svc::OutputDebugString(data, size);
    AMS_UNUSED(result);
}

/* Выводит строки пакета в системный канал отладки, по одной строке за вызов. */
void PrintLinesToDebug(const char *data, size_t size) {
    size_t start = 0;
    while (start < size) {
        const char *end = static_cast<const char *>(std::memchr(data + start, '\n', size - start));
        if (end == nullptr) {
            break;
        }

        const size_t length = static_cast<size_t>(end - (data + start)) + 1;
        PrintToDebug(data + start, length);
        start += length;
    }
}

/* Отправляет строки пакета по UDP, по одной датаграмме на строку. Если сеть ещё не готова, остаток пакета
   по UDP не уходит: эти строки всё равно попадают в файл. */
void SendBatchByUdp(const char *data, size_t size) {
    if (!udp_log::IsEnabled()) {
        return;
    }

    size_t start = 0;
    while (start < size && udp_log::IsEnabled()) {
        const char *end = static_cast<const char *>(std::memchr(data + start, '\n', size - start));
        if (end == nullptr) {
            break;
        }

        const size_t length = static_cast<size_t>(end - (data + start)) + 1;
        switch (udp_log::Send(data + start, length)) {
            case udp_log::SendResult::Sent:
                break;
            case udp_log::SendResult::NotReady:
                return;
            case udp_log::SendResult::Failed:
                /* Причина пишется в лог один раз за серию неудач. Остаток пакета по UDP не уходит:
                 * эти строки всё равно попадают в файл. */
                LogThreadLine("Отправка лога по UDP не удаётся уже 60 секунд. Последняя неудача: %s. Попытки продолжаются раз в 5 секунд", udp_log::GetFailureReason());
                return;
        }

        start += length;
    }
}

/* Принадлежит потоку журнала: неудачи записи после последней удачной, для повтора сообщения не чаще чем через 30. */
size_t g_write_failures = 0;

/* Выводит пакет строк: сначала по UDP, затем в файл на карте памяти одним обращением.
   Разовая неудача записи журнал не выключает: строки пакета уходят в системный канал отладки,
   сообщение о причине пишется в первый раз и затем через каждые 30 неудач. Если файловый лог
   выключен рядом неудач, строки уходят только в системный канал отладки. */
void OutputBatch(const char *data, size_t size) {
    SendBatchByUdp(data, size);

    if (!g_log_file.IsEnabled()) {
        PrintLinesToDebug(data, size);
        return;
    }

    const Result write_result = g_log_file.Write(data, size);
    if (R_SUCCEEDED(write_result)) {
        g_write_failures = 0;
        return;
    }

    PrintLinesToDebug(data, size);
    if (g_log_file.IsEnabled()) {
        g_write_failures++;
        if (g_write_failures == 1 || g_write_failures % 30 == 0) {
            LogThreadLine("Запись в файл лога не удалась: ошибка %u-%u (неудача %u). Запись продолжается со следующим пакетом",
                          static_cast<unsigned>(write_result.GetModule()), static_cast<unsigned>(write_result.GetDescription()),
                          static_cast<unsigned>(g_write_failures));
        }
        return;
    }

    /* Причина печатается после строк, которые не попали в файл: они всё равно уходят в системный канал отладки. */
    LogThreadLine("Запись в файл лога не удалась: ошибка %u-%u. Файловый лог отключён до конца работы модуля",
                  static_cast<unsigned>(write_result.GetModule()), static_cast<unsigned>(write_result.GetDescription()));
}

/* Вынимает из буфера строки и выводит их. Возвращает true, если в буфере ещё остались строки. */
bool ProcessLogBuffer(bool is_final) {
    u64 lost = 0;
    size_t size = g_log_buffer.Pop(g_log_batch, LogBatchSize, is_final, std::addressof(lost));

    /* О потерянных строках пишется одна строка, как только в буфере снова есть место. */
    if (lost > 0) {
        const size_t length = FormatLogLine(g_log_batch + size, sizeof(g_log_batch) - size,
                                            "Потеряно строк лога: %llu (буфер лога был полон)", static_cast<unsigned long long>(lost));
        size += length;
    }

    if (size > 0) {
        OutputBatch(g_log_batch, size);
    }

    return !g_log_buffer.IsEmpty();
}

void LogThreadMain(void *) {
    while (!g_log_stop_requested.load(std::memory_order_acquire)) {
        g_log_event.TimedWait(LogLineWaitMax);

        /* Вынимается всё, что накопилось: строки, пришедшие за время записи, выводятся следующим пакетом. */
        while (!g_log_stop_requested.load(std::memory_order_acquire) && ProcessLogBuffer(false)) {
            /* Пакет выводится, пока в буфере есть строки. */
        }
    }

    /* Остановка: остаток буфера сбрасывается на карту памяти, пока буфер не опустеет, но не дольше LogFlushTimeLimit:
       остальные потоки могут писать строки и сейчас, а тот, кто ждёт остановки, не может ждать вечно. */
    const TimeSpan deadline = os::GetSystemTick().ToTimeSpan() + LogFlushTimeLimit;
    while (true) {
        ProcessLogBuffer(true);
        if (g_log_buffer.IsEmpty() || os::GetSystemTick().ToTimeSpan() >= deadline) {
            break;
        }
    }

    udp_log::Finalize();

    /* После остановки строку уже некому вывести: она сразу уходит в системный канал отладки. */
    g_log_direct.store(true, std::memory_order_relaxed);

    g_log_thread_finished.store(true, std::memory_order_release);
    g_log_done.Signal();
}

/* Запускает поток журнала. Строки, накопленные в буфере с момента запуска модуля, выводятся им первыми. */
void StartLogThread() {
    const s32 priority = os::GetThreadCurrentPriority(os::GetCurrentThread());
    const Result result = os::CreateThread(std::addressof(g_log_thread), LogThreadMain, nullptr, g_log_thread_stack, sizeof(g_log_thread_stack), priority);
    if (R_FAILED(result)) {
        /* Поток журнала не создался. Работа модуля это не ломает: файл лога закрыт, а строки уходят только
           в системный канал отладки. Накопленное с начала работы выводится сразу. */
        g_log_file.Disable();
        udp_log::Disable();
        g_log_direct.store(true, std::memory_order_relaxed);
        while (ProcessLogBuffer(true)) {
            /* Буфер опустошается. */
        }
        return;
    }

    os::SetThreadNamePointer(std::addressof(g_log_thread), "runx_module.LogThread");
    g_log_thread_started.store(true, std::memory_order_release);
    os::StartThread(std::addressof(g_log_thread));
}

/* Кладёт готовую строку в буфер и будит поток журнала. Вызывается в том числе из наблюдателя журнала,
   поэтому сама наблюдателей не вызывает. Когда потоку журнала строку отдать некому, она сразу уходит
   в системный канал отладки. */
void PutLogRecord(const char *data, size_t size) {
    if (g_log_direct.load(std::memory_order_relaxed)) {
        PrintToDebug(data, size);
        return;
    }

    if (g_log_buffer.TryPush(data, size)) {
        g_log_event.Signal();
    }
}

/* Наблюдатель AMS_LOG: сообщения модуля и библиотеки попадают в буфер лога. */
void BufferLogObserver(const diag::LogMetaData &meta, const diag::LogBody &body, void *) {
    AMS_UNUSED(meta);

    char line[LogBuffer::RecordLengthMax];
    size_t size = std::min(body.message_size, sizeof(line));
    std::memcpy(line, body.message, size);

    /* Запись заканчивается переводом строки: так записи в пакете отделяются друг от друга. */
    if (size == 0 || line[size - 1] != '\n') {
        if (size < sizeof(line)) {
            size++;
        }
        line[size - 1] = '\n';
    }

    PutLogRecord(line, size);
}

}

void InitializeLog() {
    /* Файл лога открывается один раз, при старте модуля, до регистрации перехвата. Если открыть не удалось,
       файловый лог выключен до конца работы модуля, а строки уходят по UDP и в системный канал отладки. */
    const Result open_result = g_log_file.Open();
    if (R_FAILED(open_result)) {
        LogLine("Не удалось открыть файл лога на карте памяти: ошибка %u-%u. Файловый лог выключен до конца работы модуля",
                static_cast<unsigned>(open_result.GetModule()), static_cast<unsigned>(open_result.GetDescription()));
    }

    /* Адрес для вывода по UDP читается до старта потока журнала: дальше его никто не меняет. */
    udp_log::Load();

    /* Сообщения AMS_LOG модуля и библиотеки тоже идут в буфер: раньше они писались в файл сразу. */
    diag::impl::ReplaceDefaultLogObserver(BufferLogObserver);

    StartLogThread();
}

bool StopLogThread(TimeSpan timeout) {
    /* Поток журнала не создавался либо уже закончил работу. */
    if (!g_log_thread_started.load(std::memory_order_acquire) || g_log_thread_finished.load(std::memory_order_acquire)) {
        return true;
    }

    g_log_stop_requested.store(true, std::memory_order_release);
    g_log_event.Signal();

    /* Событие с автосбросом достаётся первому дождавшемуся, поэтому результат проверяется по флагу: поток мог
       завершиться и после того, как время ожидания вышло. */
    const bool done = g_log_done.TimedWait(timeout);
    if (done || g_log_thread_finished.load(std::memory_order_acquire)) {
        os::WaitThread(std::addressof(g_log_thread));
        return true;
    }

    /* Поток не успел: он стоит в обращении к карте памяти или к сети и может использовать файл лога в любой момент.
       Файл лога после этого не трогается, а строки уходят только в системный канал отладки. */
    g_log_direct.store(true, std::memory_order_relaxed);
    return false;
}

void FinalizeLog() {
    /* Поток журнала останавливается и сбрасывает остаток буфера на карту памяти. */
    const bool stopped = StopLogThread(LogStopWait);

    /* Дальше сообщения AMS_LOG идут в системный канал отладки, как до запуска журнала. */
    diag::impl::ResetDefaultLogObserver();

    /* Файл больше не открывается: поток журнала остановлен, а следующие строки уходят только в системный
       канал отладки. */
    if (stopped) {
        g_log_file.Disable();
    }
}

void LogLine(const char *format, ...) {
    char line[LogLineLengthMax];

    /* Строка только форматируется и кладётся в буфер: на пути запроса нет ни карты памяти, ни ожиданий. */
    std::va_list vl;
    va_start(vl, format);
    const size_t length = FormatLogLineV(line, sizeof(line), format, vl);
    va_end(vl);

    PutLogRecord(line, length);
}

constinit std::atomic<bool> g_log_all_mitm_decisions{false};

void SetLogAllMitmDecisions(bool enabled) {
    g_log_all_mitm_decisions.store(enabled, std::memory_order_relaxed);
}

constinit std::atomic<bool> g_log_commands{false};

void SetLogCommands(bool enabled) {
    g_log_commands.store(enabled, std::memory_order_relaxed);
}

bool IsCommandTraceEnabled() {
    return g_log_commands.load(std::memory_order_relaxed);
}

void TraceCommand(u64 program_id, const char *object, const char *command) {
    /* Трассировка включается файлом log-commands.flag. Без него на пути запроса остаётся одна проверка флага. */
    if (!g_log_commands.load(std::memory_order_relaxed)) {
        return;
    }

    LogLine("Процесс %016lx, %s: команда %s",
            static_cast<unsigned long>(program_id), object, command);
}

Result TracePassthrough(u64 program_id, const char *object, u32 command) {
    if (g_log_commands.load(std::memory_order_relaxed)) {
        LogLine("Процесс %016lx, %s: команда %u передана службе без обработки",
                static_cast<unsigned long>(program_id), object, static_cast<unsigned>(command));
    }

    R_RETURN(sm::mitm::ResultShouldForwardToSession());
}

void LogMitmDecision(const char *service_name, u64 program_id, bool should_mitm) {
    /* Отказ системному процессу не пишется: при загрузке консоли таких решений сотни, и они заполнили бы лог.
       Пишутся положительные решения и все решения по играм. В подробном режиме пишётся каждое решение. */
    const bool log_all = g_log_all_mitm_decisions.load(std::memory_order_relaxed);
    if (!log_all && !should_mitm && !ncm::IsApplicationId(ncm::ProgramId{program_id})) {
        return;
    }

    LogLine("Клиент службы %s: процесс %016lx %s", service_name, static_cast<unsigned long>(program_id),
            should_mitm ? "перехватывается" : "не перехватывается");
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
