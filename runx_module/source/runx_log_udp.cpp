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
#include "runx_log_udp.hpp"
#include "runx_log.hpp"
#include "runx_log_target.hpp"
#include <stratosphere.hpp>

/* Сокеты берутся из libnx напрямую. Обёртка ams::socket из libstratosphere завершает процесс при неудаче
   инициализации и при неожиданном результате службы bsd: для перехватчика это остановка загрузки консоли.
   Функции libnx возвращают ошибку как Result или как -1 с errno и не содержат аварийных выходов. */
extern "C" {
#include <switch/services/bsd.h>
#include <switch/runtime/devices/socket.h>
}

#include <netinet/in.h>
#include <sys/socket.h>
#include <fcntl.h>

namespace ams::runx::udp_log {
namespace {

constexpr const char *LogTargetPathFormat = "%s:/atmosphere/config/runx-module/log-target.txt";

/* Сам адрес занимает несколько десятков байт, остальное в файле могут занимать комментарии. */
constexpr size_t LogTargetFileLengthMax = 0x200;

constexpr size_t FailureReasonLengthMax = 192;

/* Попытки работы с сетью повторяются не чаще, чем раз в две секунды: при старте модуля сеть может быть ещё
   не готова. Если неудачи идут минуту, попытки продолжаются реже, но не прекращаются: сеть может вернуться,
   а включить вывод повторно без перезагрузки консоли нельзя. Успешная отправка начинает отсчёт заново. */
constexpr TimeSpan RetryInterval     = TimeSpan::FromSeconds(2);
constexpr TimeSpan LongFailureAfter  = TimeSpan::FromSeconds(60);
constexpr TimeSpan SlowRetryInterval = TimeSpan::FromSeconds(5);

/* Параметры службы bsd взяты из лёгкой конфигурации системных модулей Atmosphère: она рассчитана на немногие
   сокеты и проверена в системных модулях. Число сеансов службы bsd: модулю хватает двух. */
constexpr u32 TcpSendBufferSize    = 16_KB;
constexpr u32 TcpReceiveBufferSize = 16_KB;
constexpr u32 UdpSendBufferSize    = 9_KB;
constexpr u32 UdpReceiveBufferSize = 42240;
constexpr u32 SocketBufferEfficiency = 2;
constexpr u32 BsdSessionCount = 2;

/* Служба bsd требует от памяти драйвера сокетов не меньше
   (tcp_tx + tcp_rx + udp_tx + udp_rx с округлением до страницы) * sb_efficiency. */
constexpr size_t TransferMemorySize = util::AlignUp(TcpSendBufferSize + TcpReceiveBufferSize + UdpSendBufferSize + UdpReceiveBufferSize, os::MemoryPageSize) * SocketBufferEfficiency;

/* Память драйвера сокетов. Она статическая, чтобы не зависеть от кучи: служба bsd делает из неё transfer memory. */
alignas(os::MemoryPageSize) constinit u8 g_bsd_memory[TransferMemorySize];

/* Флаг неблокирующего режима службы bsd: в таком виде его передаёт службе обёртка fcntl из libnx. */
constexpr int NonBlockingFlag = 0x800;

/* Состояние отправки. Им пользуется только поток журнала, кроме enabled до старта потока. */
struct SenderState {
    bool enabled = false;
    bool bsd_initialized = false;
    bool failing = false; /* Идёт серия неудач без единого успеха, с failing_since. */
    bool long_failure_reported = false; /* О начале долгой серии неудач уже написано в лог. */
    int socket = -1;
    TimeSpan failing_since{0};
    TimeSpan retry_at{0};
    log_target::Target target{};
    struct sockaddr_in address{};
    char failure_reason[FailureReasonLengthMax]{};
};

constinit SenderState g_state{};

SendResult NoteFailure(const char *format, ...) __attribute__((format(printf, 1, 2)));

/* Запоминает неудачу: следующая попытка не раньше чем через RetryInterval. Когда неудачи идут уже минуту,
   попытки идут реже, а поток журнала один раз за серию пишет в лог причину. Вывод по UDP не выключается. */
SendResult NoteFailure(const char *format, ...) {
    std::va_list vl;
    va_start(vl, format);
    util::VSNPrintf(g_state.failure_reason, sizeof(g_state.failure_reason), format, vl);
    va_end(vl);

    const TimeSpan now = os::GetSystemTick().ToTimeSpan();
    if (!g_state.failing) {
        g_state.failing               = true;
        g_state.failing_since         = now;
        g_state.long_failure_reported = false;
    }

    const bool long_failure = now - g_state.failing_since >= LongFailureAfter;
    if (long_failure && !g_state.long_failure_reported) {
        g_state.long_failure_reported = true;
        g_state.retry_at              = now + SlowRetryInterval;
        return SendResult::Failed;
    }

    g_state.retry_at = now + (long_failure ? SlowRetryInterval : RetryInterval);
    return SendResult::NotReady;
}

/* Описает код результата службы bsd и errno одним текстом. */
void DescribeBsdError(char *out, size_t out_size, Result result, int error) {
    if (R_FAILED(result)) {
        util::SNPrintf(out, out_size, "ошибка %u-%u", static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()));
    } else {
        util::SNPrintf(out, out_size, "errno %d", error);
    }
}

/* Запоминает неудачу последнего обращения к службе bsd: код и errno берутся из потоковых переменных libnx. */
SendResult NoteLastBsdFailure(const char *stage) {
    const Result result(g_bsdResult);
    const int error = g_bsdErrno;

    char description[96];
    DescribeBsdError(description, sizeof(description), result, error);
    return NoteFailure("%s: %s", stage, description);
}

/* Версия конфигурации службы bsd зависит от версии системы. Выбор повторяет socketInitialize из libnx. */
constexpr u32 GetBsdConfigVersion(u32 version) {
    if (version <= 0x2FFFF) { return 1; } /* До 3.0.0. */
    if (version <= 0x3FFFF) { return 2; }
    if (version <= 0x4FFFF) { return 3; }
    if (version <= 0x5FFFF) { return 4; }
    if (version <= 0x7FFFF) { return 5; }
    if (version <= 0x8FFFF) { return 6; }
    if (version <= 0xCFFFF) { return 7; }
    return version <= 0xFFFFF ? 8 : 9;
}

/* Инициализирует сокеты и создаёт сокет. При неудаче возвращает false, а следующая попытка ждёт RetryInterval. */
bool TryInitialize() {
    if (!g_state.bsd_initialized) {
        BsdInitConfig config{};
        config.version             = GetBsdConfigVersion(hos::GetVersion());
        config.tmem_buffer         = g_bsd_memory;
        config.tmem_buffer_size    = sizeof(g_bsd_memory);
        config.tcp_tx_buf_size     = TcpSendBufferSize;
        config.tcp_rx_buf_size     = TcpReceiveBufferSize;
        config.tcp_tx_buf_max_size = 0;
        config.tcp_rx_buf_max_size = 0;
        config.udp_tx_buf_size     = UdpSendBufferSize;
        config.udp_rx_buf_size     = UdpReceiveBufferSize;
        config.sb_efficiency       = SocketBufferEfficiency;

        /* Неудача не прерывает работу модуля: попытка повторится через две секунды. */
        const ::Result init_result = ::bsdInitialize(std::addressof(config), BsdSessionCount, BsdServiceType_Auto);
        if (R_FAILED(init_result)) {
            char description[96];
            DescribeBsdError(description, sizeof(description), Result(static_cast<u32>(init_result)), 0);
            NoteFailure("инициализация сокетов: %s", description);
            return false;
        }
        g_state.bsd_initialized = true;
    }

    if (g_state.socket < 0) {
        g_state.socket = ::bsdSocket(AF_INET, SOCK_DGRAM, 0);
        if (g_state.socket < 0) {
            NoteLastBsdFailure("создание сокета");
            return false;
        }

        /* Неблокирующий режим: отправка датаграммы никогда не ждёт и не задерживает запись в файл.
           Без него вывод по UDP не включается. */
        if (::bsdFcntl(g_state.socket, F_SETFL, NonBlockingFlag) < 0) {
            const Result result(g_bsdResult);
            const int error = g_bsdErrno;

            ::bsdClose(g_state.socket);
            g_state.socket = -1;

            char description[96];
            DescribeBsdError(description, sizeof(description), result, error);
            NoteFailure("перевод сокета в неблокирующий режим: %s", description);
            return false;
        }

        /* Адрес цели. Порт записывается в сетевом порядке байтов, октеты адреса идут по порядку. */
        g_state.address            = {};
        g_state.address.sin_family = AF_INET;
        const unsigned port = g_state.target.port;
        g_state.address.sin_port   = static_cast<in_port_t>(((port & 0xFF) << 8) | (port >> 8));
        auto *address_bytes = reinterpret_cast<u8 *>(std::addressof(g_state.address.sin_addr));
        for (size_t i = 0; i < 4; i++) {
            address_bytes[i] = g_state.target.address[i];
        }
    }

    return true;
}

const char *DescribeVerdict(log_target::Verdict verdict) {
    switch (verdict) {
        case log_target::Verdict::ExtraEntry:   return "запись не одна";
        case log_target::Verdict::BadAddress:   return "адрес не является IPv4";
        case log_target::Verdict::NoPort:       return "нет порта";
        case log_target::Verdict::BadPort:      return "порт не является числом от 1 до 65535";
        case log_target::Verdict::PortTooLarge: return "порт больше 65535";
        case log_target::Verdict::Garbage:      return "после порта есть лишний текст";
        AMS_UNREACHABLE_DEFAULT_CASE();
    }
}

}

void Load() {
    char path[0x80];
    util::SNPrintf(path, sizeof(path), LogTargetPathFormat, ams::fs::impl::SdCardFileSystemMountName);

    fs::FileHandle handle;
    const Result open_result = fs::OpenFile(std::addressof(handle), path, fs::OpenMode_Read);
    if (R_FAILED(open_result)) {
        /* Файла нет: вывод по UDP выключен, и это не ошибка. */
        if (!fs::ResultPathNotFound::Includes(open_result)) {
            LogLine("Не удалось прочитать atmosphere/config/runx-module/log-target.txt: ошибка %u-%u. Вывод лога по UDP выключен",
                    static_cast<unsigned>(open_result.GetModule()), static_cast<unsigned>(open_result.GetDescription()));
        }
        return;
    }
    ON_SCOPE_EXIT { fs::CloseFile(handle); };

    /* Читается на байт больше допустимого, чтобы заметить лишние данные. */
    char data[LogTargetFileLengthMax + 1];
    size_t read_size = 0;
    const Result read_result = fs::ReadFile(std::addressof(read_size), handle, 0, data, sizeof(data));
    if (R_FAILED(read_result)) {
        LogLine("Не удалось прочитать atmosphere/config/runx-module/log-target.txt: ошибка %u-%u. Вывод лога по UDP выключен",
                static_cast<unsigned>(read_result.GetModule()), static_cast<unsigned>(read_result.GetDescription()));
        return;
    }

    /* Файл длиннее допустимого считается повреждённым: его содержимое не разбирается. */
    if (read_size > LogTargetFileLengthMax) {
        LogLine("Файл atmosphere/config/runx-module/log-target.txt длиннее %u байт. Вывод лога по UDP выключен",
                static_cast<unsigned>(LogTargetFileLengthMax));
        return;
    }

    log_target::Target target{};
    const log_target::Verdict verdict = log_target::Parse(data, read_size, std::addressof(target));
    if (verdict == log_target::Verdict::Ok) {
        g_state.target  = target;
        g_state.enabled = true;
        LogLine("Строки лога отправляются по UDP на %u.%u.%u.%u:%u",
                static_cast<unsigned>(target.address[0]), static_cast<unsigned>(target.address[1]),
                static_cast<unsigned>(target.address[2]), static_cast<unsigned>(target.address[3]),
                static_cast<unsigned>(target.port));
        return;
    }

    /* Файл, в котором осталась только закомментированная запись, значит то же, что отсутствие файла:
       вывод выключен без предупреждения. */
    if (verdict == log_target::Verdict::Empty) {
        return;
    }

    LogLine("Файл atmosphere/config/runx-module/log-target.txt некорректен: %s. Ожидается одна строка вида IPv4:порт, например 192.168.1.240:28780. Вывод лога по UDP выключен",
            DescribeVerdict(verdict));
}

void Disable() {
    g_state.enabled = false;
}

bool IsEnabled() {
    return g_state.enabled;
}

const char *GetFailureReason() {
    return g_state.failure_reason;
}

SendResult Send(const char *line, size_t length) {
    if (!g_state.enabled) {
        return SendResult::NotReady;
    }

    /* После неудачи попытки идут не чаще, чем раз в RetryInterval. */
    const TimeSpan now = os::GetSystemTick().ToTimeSpan();
    if (g_state.failing && now < g_state.retry_at) {
        return SendResult::NotReady;
    }

    if (!TryInitialize()) {
        return g_state.enabled ? SendResult::NotReady : SendResult::Failed;
    }

    const ssize_t sent = ::bsdSendTo(g_state.socket, line, length, 0,
                                     reinterpret_cast<const struct sockaddr *>(std::addressof(g_state.address)), sizeof(g_state.address));
    if (sent < 0) {
        return NoteLastBsdFailure("отправка датаграммы");
    }
    if (static_cast<size_t>(sent) != length) {
        return NoteFailure("отправка датаграммы: отправлено %d из %u байт", static_cast<int>(sent), static_cast<unsigned>(length));
    }

    /* Успех снимает серию неудач: минута отсчитывается заново при следующей неудаче. */
    g_state.failing = false;
    return SendResult::Sent;
}

void Finalize() {
    if (g_state.socket >= 0) {
        ::bsdClose(g_state.socket);
        g_state.socket = -1;
    }
    if (g_state.bsd_initialized) {
        ::bsdExit();
        g_state.bsd_initialized = false;
    }
}

}
