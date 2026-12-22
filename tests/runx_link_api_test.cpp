/* Проверка обмена с маршрутом привязки на компьютере: сборка запроса, разбор ответа и ответа HTTP.
   Запуск: tools/test-runx-link.sh */

#include "../runx-link/source/runx_link_api.hpp"

#include <cstdio>
#include <string>

using namespace runx::link;

namespace {

int g_checks = 0;
int g_failed = 0;

void Check(bool condition, const char *name) {
    g_checks++;
    if (!condition) {
        g_failed++;
        std::printf("провал: %s\n", name);
    }
}

void CheckEqual(const std::string &actual, const std::string &expected, const char *name) {
    g_checks++;
    if (actual != expected) {
        g_failed++;
        std::printf("провал: %s\n  ожидалось: %s\n  получилось: %s\n", name, expected.c_str(), actual.c_str());
    }
}

void TestRequest() {
    std::string body;
    Check(BuildRequest(Intent::Login, "LinkPlayer", "Secret-42", "", body), "запрос входа собирается");
    CheckEqual(body, R"({"intent":"login","nickname":"LinkPlayer","password":"Secret-42","passwordRepeat":""})", "тело входа");

    Check(BuildRequest(Intent::Register, "nik", "a\"b\\c\nd\t", "a\"b\\c\nd\t", body), "запрос регистрации собирается");
    CheckEqual(body, R"({"intent":"register","nickname":"nik","password":"a\"b\\c\nd\t","passwordRepeat":"a\"b\\c\nd\t"})", "экранирование кавычки, черты и управляющих знаков");

    Check(BuildRequest(Intent::Login, "ник", "пароль", "", body), "кириллица проходит как есть");
    CheckEqual(body, "{\"intent\":\"login\",\"nickname\":\"\xd0\xbd\xd0\xb8\xd0\xba\",\"password\":\"\xd0\xbf\xd0\xb0\xd1\x80\xd0\xbe\xd0\xbb\xd1\x8c\",\"passwordRepeat\":\"\"}", "кириллица в теле");

    Check(!BuildRequest(Intent::Login, std::string(65, 'a'), "p", "", body), "слишком длинный ник отклонён");
    Check(!BuildRequest(Intent::Login, "nik", std::string(513, 'p'), "", body), "слишком длинный пароль отклонён");
    char control[2] = {static_cast<char>(0x01), '\0'};
    Check(BuildRequest(Intent::Login, "nik", control, "", body) && body.find("\\u0001") != std::string::npos, "управляющий знак экранирован");
}

void TestReply() {
    Reply reply;
    Check(ParseReply(R"({"code":"abc_-43","nickname":"LinkPlayer"})", reply) && reply.granted, "успех разобран");
    CheckEqual(reply.code, "abc_-43", "код из ответа");
    CheckEqual(reply.nickname, "LinkPlayer", "ник из ответа");

    Check(ParseReply(R"({"code":null,"nickname":null,"error":"\u041d\u0435\u0432\u0435\u0440\u043d\u044b\u0439 \u043d\u0438\u043a"})", reply) && !reply.granted, "отказ разобран");
    CheckEqual(reply.error, "\xd0\x9d\xd0\xb5\xd0\xb2\xd0\xb5\xd1\x80\xd0\xbd\xd1\x8b\xd0\xb9 \xd0\xbd\xd0\xb8\xd0\xba", "сообщение об ошибке раскодировано из \\u");

    Check(ParseReply(R"({"code":null,"error":"smile \ud83d\ude00 end"})", reply), "пара surrogate разобрана");
    CheckEqual(reply.error, "smile \xf0\x9f\x98\x80 end", "surrogate pair в UTF-8");

    Check(ParseReply(R"({"error":"a\"b\\c"})", reply), "экранирование внутри ответа");
    CheckEqual(reply.error, "a\"b\\c", "строка с экранированными знаками");

    Check(!ParseReply("{\"code\":null}", reply), "пустой код без сообщения это не ответ");
    Check(!ParseReply("not json", reply), "не JSON не разбирается");
}

void TestHttp() {
    int status = 0;
    std::string body;

    Check(ParseHttpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}x", status, body), "ответ с длиной разобран");
    Check(status == 200, "статус 200");
    CheckEqual(body, "{\"a\":1}", "тело по длине");

    Check(ParseHttpResponse("HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":\r\n3\r\n123\r\n0\r\n\r\n", status, body), "chunked разобран");
    CheckEqual(body, "{\"a\":123", "тело из кусков");

    Check(ParseHttpResponse("HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\n{\"error\":\"bad\"}", status, body) && body == "{\"error\":\"bad\"}", "chunked с уже собранным телом принимается");
    Check(!ParseHttpResponse("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n", status, body), "ответ без конца заголовков отклонён");
    Check(ParseHttpResponse("HTTP/1.0 204 No Content\r\n\r\n", status, body) && status == 204 && body.empty(), "пустое тело без длины");
}

void TestInterpret() {
    Outcome outcome = Interpret(200, R"({"code":"abc","nickname":"Nik"})");
    Check(outcome.ok && outcome.reply.code == "abc", "200 с кодом это успех");

    outcome = Interpret(400, R"({"code":null,"nickname":null,"error":"Bad"})");
    Check(!outcome.ok && outcome.failure == "Bad", "сообщение сервера становится причиной");

    outcome = Interpret(200, R"({"code":null,"error":"Broken"})");
    Check(!outcome.ok, "200 без кода не успех");

    outcome = Interpret(503, "<html>busy</html>");
    Check(!outcome.ok && outcome.failure.find("503") != std::string::npos, "чужой ответ описан статусом");
}

}

int main() {
    TestRequest();
    TestReply();
    TestHttp();
    TestInterpret();
    std::printf("все проверки пройдены (%d)\n", g_checks);
    return g_failed == 0 ? 0 : 1;
}
