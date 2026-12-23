/* Сеть: запрос по HTTPS через службу TLS. */
#include "runx_link_net.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <switch.h>

#include <cstdio>
#include <cstring>

namespace runx::link {

    namespace {

        constexpr u16 ServerPort   = 443;
        constexpr u32 IoTimeoutMs  = 15000;
        constexpr size_t ResponseLengthMax = 16 * 1024;

        constexpr u32 VerifyFull = SslVerifyOption_PeerCa | SslVerifyOption_HostName | SslVerifyOption_DateCheck;

        void Describe(Result result, char *out, size_t out_size) {
            std::snprintf(out, out_size, "%u-%u", static_cast<unsigned>(R_MODULE(result)), static_cast<unsigned>(R_DESCRIPTION(result)));
        }

        /* Адрес сервера. Сначала берётся адрес из настройки: у сервера RunX он задан прямо, и запрос не зависит
           от DNS. Сертификат всё равно проверяется по имени сервера. Если в настройке только имя, оно разрешается
           системным резолвером. */
        bool Resolve(const Server &server, sockaddr_in &target, std::string &failure) {
            target            = sockaddr_in{};
            target.sin_family = AF_INET;
            target.sin_port   = htons(ServerPort);
            if (inet_pton(AF_INET, server.address, &target.sin_addr) == 1) {
                return true;
            }

            addrinfo hints{};
            hints.ai_family   = AF_INET;
            hints.ai_socktype = SOCK_STREAM;
            addrinfo *result = nullptr;
            const int resolved = getaddrinfo(server.name, nullptr, &hints, &result);
            if (resolved != 0 || result == nullptr) {
                failure = "Имя сервера RunX не разрешается: консоль не получила ответ от DNS.";
                return false;
            }
            std::memcpy(&target, result->ai_addr, sizeof(target));
            freeaddrinfo(result);
            return true;
        }

        /* Подключается обычным блокирующим вызовом, как RunX Probe: домашние программы не поддерживают
           неблокирующий режим для сокетов. Вызов идёт в фоновой нити, экран в это время отвечает. */
        bool Connect(const sockaddr_in &target, int fd, std::string &failure) {
            if (connect(fd, reinterpret_cast<const sockaddr *>(&target), sizeof(target)) != 0) {
                const int error   = errno;
                char text[256];
                std::snprintf(text, sizeof(text), "Не удалось подключиться к серверу RunX (%s): ошибка сети %d. Проверьте подключение консоли к интернету.",
                              inet_ntoa(target.sin_addr), error);
                failure = text;
                return false;
            }
            return true;
        }

        bool WriteAll(SslConnection &connection, const std::string &request) {
            size_t sent = 0;
            while (sent < request.size()) {
                u32 written = 0;
                if (R_FAILED(sslConnectionWrite(&connection, request.data() + sent, static_cast<u32>(request.size() - sent), &written))) {
                    return false;
                }
                if (written == 0) {
                    return false;
                }
                sent += written;
            }
            return true;
        }

        /* Читает до закрытия соединения или предела размера. */
        bool ReadAll(SslConnection &connection, std::string &response) {
            char buffer[2048];
            while (response.size() < ResponseLengthMax) {
                u32 part = 0;
                const Result result = sslConnectionRead(&connection, buffer, sizeof(buffer), &part);
                if (R_FAILED(result)) {
                    return false;
                }
                if (part == 0) {
                    return true;
                }
                response.append(buffer, part);
            }
            return response.size() < ResponseLengthMax;
        }

    }

    void LoadServer(Server &server) {
        std::snprintf(server.address, sizeof(server.address), "%s", DefaultAddress);
        std::snprintf(server.name, sizeof(server.name), "%s", DefaultName);

        FILE *file = std::fopen(ServerConfigPath, "rb");
        if (file == nullptr) {
            return;
        }
        char address[sizeof(server.address)]{};
        char name[sizeof(server.name)]{};
        const bool has_address = std::fgets(address, sizeof(address), file) != nullptr;
        const bool has_name    = std::fgets(name, sizeof(name), file) != nullptr;
        std::fclose(file);

        if (has_address) {
            address[std::strcspn(address, "\r\n")] = '\0';
        }
        if (has_name) {
            name[std::strcspn(name, "\r\n")] = '\0';
        }
        if (has_address && address[0] != '\0' && std::strlen(address) < sizeof(server.address)) {
            std::snprintf(server.address, sizeof(server.address), "%s", address);
        }
        if (has_name && name[0] != '\0') {
            std::snprintf(server.name, sizeof(server.name), "%s", name);
        }
    }

    bool HttpsPost(const Server &server, const char *path, const char *body, std::string &response, std::string &failure) {
        response.clear();
        failure.clear();

        sockaddr_in target{};
        if (!Resolve(server, target, failure)) {
            return false;
        }

        const int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            failure = "Не удалось создать сокет: сеть консоли не готова.";
            return false;
        }

        SslContext context{};
        SslConnection connection{};
        bool has_context    = false;
        bool has_connection = false;
        int service_fd      = -1;
        bool ok             = false;
        const char *step    = "";
        char code[16]       = "0-0";

        /* Выполняет шаг службы TLS и запоминает его название и результат. */
        const auto run = [&](const char *name, Result next) {
            step = name;
            Describe(next, code, sizeof(code));
            return R_SUCCEEDED(next);
        };

        if (!Connect(target, fd, failure)) {
            /* Причина уже записана. */
        } else if (run("CreateContext", sslCreateContext(&context, SslVersion_Auto))) {
            has_context = true;
            if (run("CreateConnection", sslContextCreateConnection(&context, &connection))) {
                has_connection = true;

                errno            = 0;
                step             = "SetSocketDescriptor";
                const int returned_fd = socketSslConnectionSetSocketDescriptor(&connection, fd);
                Describe(socketGetLastResult(), code, sizeof(code));
                if (returned_fd < 0 && errno != ENOENT) {
                    has_connection = false;
                } else if (returned_fd >= 0) {
                    service_fd = returned_fd;
                }

                ok = has_connection
                    && run("SetVerifyOption", sslConnectionSetVerifyOption(&connection, VerifyFull))
                    && run("SetIoMode", sslConnectionSetIoMode(&connection, SslIoMode_Blocking))
                    && run("SetIoTimeout", sslConnectionSetIoTimeout(&connection, IoTimeoutMs))
                    && run("SetHostName", sslConnectionSetHostName(&connection, server.name, static_cast<u32>(std::strlen(server.name) + 1)));

                if (ok) {
                    u32 certificate_size = 0;
                    u32 certificates_count = 0;
                    step = "DoHandshake";
                    const Result handshake = sslConnectionDoHandshake(&connection, &certificate_size, &certificates_count, nullptr, 0);
                    Describe(handshake, code, sizeof(code));
                    if (R_FAILED(handshake)) {
                        ok       = false;
                        step     = "handshake";
                        failure  = "Сервер RunX не прошёл проверку сертификата или не ответил. Проверьте дату и время на консоли.";
                    }
                }

                if (ok) {
                    std::string request;
                    request.reserve(512 + std::strlen(body));
                    request += "POST ";
                    request += path;
                    request += " HTTP/1.1\r\nHost: ";
                    request += server.name;
                    request += "\r\nContent-Type: application/json\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: ";
                    char length[24];
                    std::snprintf(length, sizeof(length), "%zu", std::strlen(body));
                    request += length;
                    request += "\r\n\r\n";
                    request += body;

                    step = "Write";
                    if (!WriteAll(connection, request)) {
                        ok      = false;
                        failure = "Не удалось отправить запрос серверу RunX.";
                    } else {
                        step = "Read";
                        if (!ReadAll(connection, response)) {
                            ok      = false;
                            failure = "Соединение с сервером RunX оборвалось, ответ не получен.";
                        } else if (response.empty()) {
                            ok      = false;
                            failure = "Сервер RunX не прислал ответ.";
                        }
                    }
                }
            }
        }

        if (!ok && failure.empty()) {
            failure = "Служба TLS консоли отказала на шаге " + std::string(step) + " (ошибка " + code + ").";
        }

        if (service_fd >= 0) {
            close(service_fd);
        }
        if (has_connection) {
            sslConnectionClose(&connection);
        }
        if (has_context) {
            sslContextClose(&context);
        }
        close(fd);
        return ok;
    }

}
