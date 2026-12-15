/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General
 * Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

/* RunX Probe: домашняя программа, которая проверяет замену имени сервера в модуле RunX.

   Программа обращается к системной службе TLS так же, как игра: подключается к серверу RunX по адресу,
   передаёт службе имя сервера и выполняет рукопожатие с полной проверкой сертификата. Проверка сертификата
   не отключается и настройки консоли не меняются.

   Проверки:
   1. Контроль: имя RunX без замены. Ожидается успешное рукопожатие и ответ сервера.
   2. Замена: имя из списка замены модуля (поддомен nintendo.net). Ожидается, что модуль заменит его
      именем RunX и рукопожатие пройдёт.
   3. Блокировка: домен Nintendo вне списка замены. Ожидается отказ модуля до рукопожатия.
   4. Чужое имя: домен, которого нет в правилах. Ожидается ошибка рукопожатия: сервер RunX его не знает.

   Модуль перехватывает программу, только если она запущена с захватом заголовка игры: тогда её
   идентификатор для системы является идентификатором игры. При запуске из альбома программа работает
   с настоящей службой напрямую, и проверки 2 и 3 не имеют смысла.

   Результат выводится на экран и дописывается в файл sdmc:/atmosphere/logs/runx-probe.log.
   Адрес и имя сервера можно переопределить файлом sdmc:/switch/runx-probe/server.txt:
   первая строка адрес IPv4, вторая имя сервера RunX. */
#include <switch.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace {

constexpr const char *ProgramVersion   = "0.1.0";
constexpr const char *DefaultAddress   = "91.199.147.209";
constexpr const char *DefaultName      = "runx.91.199.147.209.sslip.io";
constexpr u16 ServerPort               = 443;
constexpr u32 IoTimeoutMs              = 15000;
constexpr const char *ConfigPath       = "sdmc:/switch/runx-probe/server.txt";
constexpr const char *LogPath          = "sdmc:/atmosphere/logs/runx-probe.log";

struct Server {
    char address[64]{};
    char name[256]{};
};

struct Case {
    const char *title;              /* Название проверки для экрана и лога. */
    const char *host_name;          /* Имя, которое передаётся службе TLS. */
    bool expect_set_name_failure;   /* Модуль должен отказать ещё при установке имени. */
    bool expect_handshake;          /* Ожидается ли успешное рукопожатие. */
};

FILE *g_log = nullptr;
PrintConsole *g_console = nullptr;

/* Код результата в виде «модуль-описание», как его печатает модуль. */
void Describe(Result result, char *out, size_t out_size) {
    snprintf(out, out_size, "%u-%u", static_cast<unsigned>(R_MODULE(result)), static_cast<unsigned>(R_DESCRIPTION(result)));
}

/* Выводит строку на экран и в файл лога. */
void Say(const char *format, ...) __attribute__((format(printf, 1, 2)));

void Say(const char *format, ...) {
    char line[512];
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(line, sizeof(line), format, arguments);
    va_end(arguments);

    printf("%s\n", line);
    consoleUpdate(g_console);

    if (g_log != nullptr) {
        fprintf(g_log, "%s\n", line);
        fflush(g_log);
    }
}

/* Убирает перевод строки и возврат каретки в конце строки. */
void TrimEnd(char *line) {
    size_t length = strlen(line);
    while (length > 0 && (line[length - 1] == '\n' || line[length - 1] == '\r')) {
        line[--length] = '\0';
    }
}

/* Читает адрес и имя сервера из файла конфигурации. Файла может не быть: тогда остаются значения по умолчанию. */
void LoadServer(Server &server) {
    snprintf(server.address, sizeof(server.address), "%s", DefaultAddress);
    snprintf(server.name, sizeof(server.name), "%s", DefaultName);

    FILE *config = fopen(ConfigPath, "r");
    if (config == nullptr) {
        return;
    }

    char address[sizeof(server.address)]{};
    char name[sizeof(server.name)]{};
    const bool has_address = fgets(address, sizeof(address), config) != nullptr;
    const bool has_name    = fgets(name, sizeof(name), config) != nullptr;
    fclose(config);

    TrimEnd(address);
    TrimEnd(name);

    in_addr parsed{};
    if (has_address && inet_pton(AF_INET, address, &parsed) == 1) {
        snprintf(server.address, sizeof(server.address), "%s", address);
    }
    if (has_name && name[0] != '\0') {
        snprintf(server.name, sizeof(server.name), "%s", name);
    }
}

/* Подключается к серверу по адресу. Возвращает дескриптор сокета или -1. */
int ConnectToServer(const Server &server) {
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        Say("Не удалось создать сокет: errno %d", errno);
        return -1;
    }

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port   = htons(ServerPort);
    inet_pton(AF_INET, server.address, &address.sin_addr);

    if (connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
        Say("Не удалось подключиться к %s:%u: errno %d", server.address, static_cast<unsigned>(ServerPort), errno);
        close(fd);
        return -1;
    }

    return fd;
}

/* Отправляет запрос проверки здоровья и выводит первую строку ответа. */
void RequestHealth(SslConnection &connection, const Server &server) {
    char request[512];
    const int request_length = snprintf(request, sizeof(request),
                                        "GET /health HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", server.name);

    u32 written = 0;
    Result result = sslConnectionWrite(&connection, request, static_cast<u32>(request_length), &written);
    char code[16];
    Describe(result, code, sizeof(code));
    if (R_FAILED(result) || written != static_cast<u32>(request_length)) {
        Say("Не удалось отправить запрос: %s, отправлено %u из %u байт", code, written, static_cast<unsigned>(request_length));
        return;
    }

    char response[1024]{};
    u32 received = 0;
    while (received < sizeof(response) - 1) {
        u32 part = 0;
        result = sslConnectionRead(&connection, response + received, sizeof(response) - 1 - received, &part);
        if (R_FAILED(result) || part == 0) {
            break;
        }
        received += part;
    }

    const char *line_end = strchr(response, '\r');
    const int line_length = line_end != nullptr ? static_cast<int>(line_end - response) : static_cast<int>(received);
    if (line_length > 0) {
        Say("Ответ сервера: %.*s", line_length, response);
    } else {
        Say("Сервер не прислал ответа");
    }
}

/* Выполняет одну проверку. Возвращает true, только если результат совпал с ожидаемым. */
bool RunCase(const Server &server, const Case &test) {
    Say("=== %s ===", test.title);
    Say("Имя сервера для службы TLS: %s", test.host_name);

    bool as_expected = false;
    int fd = ConnectToServer(server);
    if (fd < 0) {
        return false;
    }

    SslContext context{};
    SslConnection connection{};
    bool has_context    = false;
    bool has_connection = false;

    Result result = sslCreateContext(&context, SslVersion_Auto);
    has_context = R_SUCCEEDED(result);

    char code[16];
    if (has_context) {
        result = sslContextCreateConnection(&context, &connection);
        has_connection = R_SUCCEEDED(result);
    }
    if (has_connection) {
        int service_fd = -1;
        result = sslConnectionSetSocketDescriptor(&connection, fd, &service_fd);
    }
    if (has_connection) {
        result = sslConnectionSetVerifyOption(&connection, SslVerifyOption_PeerCa | SslVerifyOption_HostName | SslVerifyOption_DateCheck);
    }
    if (has_connection) {
        result = sslConnectionSetIoMode(&connection, SslIoMode_Blocking);
    }
    if (has_connection) {
        result = sslConnectionSetIoTimeout(&connection, IoTimeoutMs);
    }

    if (!has_connection) {
        Describe(result, code, sizeof(code));
        Say("Служба TLS не подготовила соединение: ошибка %s", code);
    } else {
        result = sslConnectionSetHostName(&connection, test.host_name, static_cast<u32>(strlen(test.host_name) + 1));
        Describe(result, code, sizeof(code));

        if (test.expect_set_name_failure) {
            if (R_FAILED(result)) {
                Say("Имя отклонено до рукопожатия: %s. Ожидалось", code);
                as_expected = true;
            } else {
                Say("Имя принято, а ожидался отказ модуля");
            }
        } else if (R_FAILED(result)) {
            Say("Не удалось установить имя сервера: ошибка %s", code);
        } else {
            u32 certificate_size = 0;
            u32 certificates_count = 0;
            result = sslConnectionDoHandshake(&connection, &certificate_size, &certificates_count, nullptr, 0);
            Describe(result, code, sizeof(code));

            if (test.expect_handshake && R_SUCCEEDED(result)) {
                Say("Рукопожатие успешно, проверка сертификата включена");
                RequestHealth(connection, server);
                as_expected = true;
            } else if (test.expect_handshake) {
                Say("Рукопожатие завершилось ошибкой %s. Ожидался успех", code);
            } else if (R_SUCCEEDED(result)) {
                Say("Рукопожатие прошло, а ожидалась ошибка");
            } else {
                Say("Рукопожатие отклонено: %s. Ожидалось", code);
                as_expected = true;
            }
        }
    }

    if (has_connection) {
        sslConnectionClose(&connection);
    }
    if (has_context) {
        sslContextClose(&context);
    }
    close(fd);

    Say("Итог проверки: %s", as_expected ? "как ожидалось" : "НЕ как ожидалось");
    return as_expected;
}

/* Объясняет, перехватывает ли модуль программу в этом режиме запуска. */
void ReportLaunchMode() {
    const AppletType type = appletGetAppletType();
    Say("Тип запуска программы: %d", static_cast<int>(type));
    if (type == AppletType_LibraryApplet) {
        Say("Программа запущена из альбома или меню домашнего: модуль её НЕ перехватывает.");
        Say("Для проверки замены запустите программу с захватом заголовка игры.");
    }
}

} // namespace

int main(int argc, char *argv[]) {
    (void)argc;
    (void)argv;

    g_console = consoleInit(nullptr);
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    fsdevMountSdmc();
    g_log = fopen(LogPath, "a");

    Say("--- RunX Probe %s ---", ProgramVersion);
    ReportLaunchMode();

    Server server;
    LoadServer(server);
    Say("Сервер RunX: %s, имя %s", server.address, server.name);

    const Result socket_result = socketInitializeDefault();
    if (R_FAILED(socket_result)) {
        char code[16];
        Describe(socket_result, code, sizeof(code));
        Say("Не удалось инициализировать сокеты: ошибка %s", code);
    } else {
        const Result ssl_result = sslInitialize(2);
        if (R_FAILED(ssl_result)) {
            char code[16];
            Describe(ssl_result, code, sizeof(code));
            Say("Не удалось инициализировать службу TLS: ошибка %s", code);
        } else {
            const Case cases[] = {
                {"1. Контроль: имя RunX без замены", server.name, false, true},
                {"2. Замена: поддомен nintendo.net из списка замены", "probe.runx-test.nintendo.net", false, true},
                {"3. Блокировка: домен Nintendo вне списка замены", "blocked.runx-test.nintendo.com", true, false},
                {"4. Чужое имя: домен, которого нет в правилах", "example.com", false, false},
            };

            int passed = 0;
            for (const Case &test : cases) {
                if (RunCase(server, test)) {
                    passed++;
                }
            }
            Say("=== Итог: пройдено %d из %d ===", passed, static_cast<int>(sizeof(cases) / sizeof(cases[0])));
            sslExit();
        }
        socketExit();
    }

    Say("Нажмите плюс, чтобы выйти");
    while (appletMainLoop()) {
        padUpdate(&pad);
        if (padGetButtonsDown(&pad) & HidNpadButton_Plus) {
            break;
        }
        consoleUpdate(g_console);
    }

    if (g_log != nullptr) {
        fclose(g_log);
    }
    consoleExit(g_console);
    return 0;
}
