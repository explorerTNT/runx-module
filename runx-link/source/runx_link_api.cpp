/* Обмен с маршрутом привязки сервера RunX: реализация. */
#include "runx_link_api.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace runx::link {

    namespace {

        /* Дописывает знак в UTF-8. */
        void AppendCodePoint(char32_t codepoint, std::string &out) {
            if (codepoint < 0x80) {
                out.push_back(static_cast<char>(codepoint));
            } else if (codepoint < 0x800) {
                out.push_back(static_cast<char>(0xC0 | (codepoint >> 6)));
                out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
            } else if (codepoint < 0x10000) {
                out.push_back(static_cast<char>(0xE0 | (codepoint >> 12)));
                out.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
            } else {
                out.push_back(static_cast<char>(0xF0 | (codepoint >> 18)));
                out.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
            }
        }

        void AppendEscaped(std::string_view text, std::string &out) {
            for (const char raw : text) {
                const auto c = static_cast<unsigned char>(raw);
                switch (raw) {
                    case '"':
                        out += "\\\"";
                        break;
                    case '\\':
                        out += "\\\\";
                        break;
                    case '\n':
                        out += "\\n";
                        break;
                    case '\r':
                        out += "\\r";
                        break;
                    case '\t':
                        out += "\\t";
                        break;
                    default:
                        if (c < 0x20) {
                            char code[8];
                            std::snprintf(code, sizeof(code), "\\u%04x", static_cast<unsigned>(c));
                            out += code;
                        } else {
                            out.push_back(raw);
                        }
                }
            }
        }

        bool HexDigit(char c, unsigned &value) {
            if (c >= '0' && c <= '9') {
                value = static_cast<unsigned>(c - '0');
                return true;
            }
            if (c >= 'a' && c <= 'f') {
                value = static_cast<unsigned>(c - 'a' + 10);
                return true;
            }
            if (c >= 'A' && c <= 'F') {
                value = static_cast<unsigned>(c - 'A' + 10);
                return true;
            }
            return false;
        }

        /* Читает строку JSON после открывающей кавычки. position указывает на знак после неё. */
        bool ReadString(std::string_view body, std::size_t &position, std::string &out) {
            out.clear();
            while (position < body.size()) {
                const char c = body[position++];
                if (c == '"') {
                    return true;
                }
                if (c != '\\') {
                    out.push_back(c);
                    continue;
                }
                if (position >= body.size()) {
                    return false;
                }
                const char escaped = body[position++];
                switch (escaped) {
                    case '"':
                    case '\\':
                    case '/':
                        out.push_back(escaped);
                        break;
                    case 'b':
                        out.push_back('\b');
                        break;
                    case 'f':
                        out.push_back('\f');
                        break;
                    case 'n':
                        out.push_back('\n');
                        break;
                    case 'r':
                        out.push_back('\r');
                        break;
                    case 't':
                        out.push_back('\t');
                        break;
                    case 'u': {
                        /* Четыре шестнадцатеричные цифры; пара surrogate кодируется одним знаком. */
                        char32_t codepoint = 0;
                        if (position + 4 > body.size()) {
                            return false;
                        }
                        for (int index = 0; index < 4; index++) {
                            unsigned digit = 0;
                            if (!HexDigit(body[position], digit)) {
                                return false;
                            }
                            codepoint = (codepoint << 4) | digit;
                            position++;
                        }
                        if (codepoint >= 0xD800 && codepoint <= 0xDBFF && position + 6 <= body.size()
                            && body[position] == '\\' && body[position + 1] == 'u') {
                            char32_t low = 0;
                            bool valid = true;
                            for (int index = 0; index < 4 && valid; index++) {
                                unsigned digit = 0;
                                valid = HexDigit(body[position + 2 + static_cast<std::size_t>(index)], digit);
                                low = (low << 4) | digit;
                            }
                            if (valid && low >= 0xDC00 && low <= 0xDFFF) {
                                position += 6;
                                codepoint = 0x10000 + ((codepoint - 0xD800) << 10) + (low - 0xDC00);
                            }
                        }
                        AppendCodePoint(codepoint, out);
                        break;
                    }
                    default:
                        return false;
                }
            }
            return false;
        }

        /* Находит поле с текстовым значением и читает его. */
        bool ReadField(std::string_view body, std::string_view key, std::string &out) {
            const std::string needle = "\"" + std::string(key) + "\"";
            const std::size_t key_position = body.find(needle);
            if (key_position == std::string_view::npos) {
                return false;
            }
            std::size_t position = key_position + needle.size();
            while (position < body.size() && (body[position] == ' ' || body[position] == '\t')) {
                position++;
            }
            if (position >= body.size() || body[position] != ':') {
                return false;
            }
            position++;
            while (position < body.size() && (body[position] == ' ' || body[position] == '\t')) {
                position++;
            }
            if (position >= body.size() || body[position] != '"') {
                return false;
            }
            position++;
            return ReadString(body, position, out);
        }

        /* Читает длину в шестнадцатеричном виде до конца строки. */
        bool ReadChunkSize(std::string_view body, std::size_t &position, std::size_t &size) {
            size = 0;
            unsigned digit = 0;
            while (position < body.size() && HexDigit(body[position], digit)) {
                size = (size << 4) | digit;
                position++;
            }
            while (position < body.size() && body[position] != '\n') {
                position++;
            }
            if (position < body.size()) {
                position++;
            }
            return true;
        }

        /* Раскладывает куски. Если тело уже собранное (начинается не с длины куска), оно берётся целиком:
           так отвечает посредник, который собрал куски сам. */
        void DecodeChunked(std::string_view body, std::string &out) {
            out.clear();
            std::size_t position = 0;
            unsigned first_digit = 0;
            if (position >= body.size() || !HexDigit(body[position], first_digit)) {
                out.assign(body);
                return;
            }
            while (position < body.size()) {
                std::size_t size = 0;
                if (!ReadChunkSize(body, position, size) || size == 0 || position + size > body.size()) {
                    return;
                }
                out.append(body.substr(position, size));
                position += size;
                if (position < body.size() && body[position] == '\r') {
                    position++;
                }
                if (position < body.size() && body[position] == '\n') {
                    position++;
                }
            }
        }

    }

    bool BuildRequest(
        Intent intent, std::string_view nickname, std::string_view password, std::string_view password_repeat, std::string &out) {
        if (nickname.size() > NicknameLengthMax || password.size() > PasswordLengthMax || password_repeat.size() > PasswordLengthMax) {
            return false;
        }
        out = "{\"intent\":\"";
        out += intent == Intent::Register ? "register" : "login";
        out += "\",\"nickname\":\"";
        AppendEscaped(nickname, out);
        out += "\",\"password\":\"";
        AppendEscaped(password, out);
        out += "\",\"passwordRepeat\":\"";
        AppendEscaped(password_repeat, out);
        out += "\"}";
        return true;
    }

    bool ParseReply(std::string_view body, Reply &reply) {
        reply = Reply{};
        if (ReadField(body, "error", reply.error) && !reply.error.empty()) {
            return true;
        }
        if (!ReadField(body, "code", reply.code) || reply.code.empty()) {
            return false;
        }
        ReadField(body, "nickname", reply.nickname);
        reply.granted = true;
        return true;
    }

    bool ParseHttpResponse(std::string_view response, int &status, std::string &body) {
        const std::size_t separator = response.find("\r\n\r\n");
        if (separator == std::string_view::npos) {
            return false;
        }
        const std::string_view head = response.substr(0, separator);
        const std::string_view rest = response.substr(separator + 4);

        const std::size_t space = head.find(' ');
        if (space == std::string_view::npos) {
            return false;
        }
        status = 0;
        for (std::size_t index = space + 1; index < head.size() && head[index] >= '0' && head[index] <= '9'; index++) {
            status = status * 10 + (head[index] - '0');
        }
        if (status < 100 || status > 599) {
            return false;
        }

        std::string lowered(head);
        std::transform(lowered.begin(), lowered.end(), lowered.begin(), [](unsigned char c) { return static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c); });

        const std::size_t length_position = lowered.find("content-length:");
        if (length_position != std::string::npos) {
            std::size_t position = length_position + 15;
            std::size_t length = 0;
            while (position < lowered.size() && lowered[position] == ' ') {
                position++;
            }
            while (position < lowered.size() && lowered[position] >= '0' && lowered[position] <= '9') {
                length = length * 10 + static_cast<std::size_t>(lowered[position] - '0');
                position++;
            }
            body.assign(rest.substr(0, std::min(length, rest.size())));
            return true;
        }

        if (lowered.find("transfer-encoding:") != std::string::npos && lowered.find("chunked") != std::string::npos) {
            DecodeChunked(rest, body);
            return true;
        }

        body.assign(rest);
        return true;
    }

    Outcome Interpret(int status, const std::string &body) {
        Outcome outcome;
        Reply reply;
        if (!ParseReply(body, reply)) {
            outcome.failure = "Сервер RunX ответил кодом " + std::to_string(status) + ", ответ не разобран.";
            return outcome;
        }
        if (status == 200 && reply.granted) {
            outcome.ok = true;
            outcome.reply = reply;
            return outcome;
        }
        outcome.reply = reply;
        outcome.failure = reply.error.empty() ? "Сервер RunX отказал, код " + std::to_string(status) + "." : reply.error;
        return outcome;
    }

}
