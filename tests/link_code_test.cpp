/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License, version 2, as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
/* Проверка разбора файла кода привязки обычным компилятором. Запуск: tools/test-link-code.sh. */
#include <cstdio>
#include <cstring>
#include <string>
#include "source/runx_link_code.hpp"

using namespace ams::runx;

namespace {

int g_checks = 0;
int g_failed = 0;

void check(bool condition, const char *what) {
    g_checks++;
    if (!condition) {
        g_failed++;
        std::printf("НЕ ПРОЙДЕНО: %s\n", what);
    }
}

/* Разбирает файл через буфер без нуля в конце: как читает модуль. */
link_code::Decision ParseFile(const std::string &text, char *out) {
    std::string copy = text;
    return link_code::Parse(copy.data(), copy.size(), out);
}

}

int main() {
    char out[link_code::CodeLengthMax + 1];

    link_code::Decision decision = ParseFile("runx-test-0001", out);
    check(decision.verdict == link_code::Verdict::Accepted && decision.length == 14 && std::strcmp(out, "runx-test-0001") == 0, "код одной строкой принят");

    std::memset(out, 'x', sizeof(out));
    decision = ParseFile("", out);
    check(decision.verdict == link_code::Verdict::None && out[0] == 'x', "пустой файл: кода нет, буфер не тронут");

    decision = ParseFile("\r\n  \n", out);
    check(decision.verdict == link_code::Verdict::None, "файл из пробельных знаков: кода нет");

    decision = ParseFile("AbC_019-.~\r\n", out);
    check(decision.verdict == link_code::Verdict::Accepted && std::strcmp(out, "AbC_019-.~") == 0, "переводы строки в конце допускаются");

    decision = ParseFile("\n  code-1\n", out);
    check(decision.verdict == link_code::Verdict::Accepted && std::strcmp(out, "code-1") == 0, "пробельные знаки в начале допускаются");

    decision = ParseFile("code with-space", out);
    check(decision.verdict == link_code::Verdict::Invalid && decision.bad_offset == 5, "пробел внутри кода не разбирается");

    decision = ParseFile("code\nsecond", out);
    check(decision.verdict == link_code::Verdict::Invalid && decision.bad_offset == 5, "вторая строка с текстом не разбирается");

    decision = ParseFile("код", out);
    check(decision.verdict == link_code::Verdict::Invalid && decision.bad_offset == 0, "нелатинские буквы не разбираются");

    decision = ParseFile("code?x=1&y=2", out);
    check(decision.verdict == link_code::Verdict::Invalid && decision.bad_offset == 4, "запрос адреса в коде не разбирается");

    const std::string long_code(link_code::CodeLengthMax + 1, 'a');
    decision = ParseFile(long_code, out);
    check(decision.verdict == link_code::Verdict::Invalid && decision.bad_offset == link_code::CodeLengthMax, "код длиннее предела не разбирается");

    const std::string limit_code(link_code::CodeLengthMax, 'a');
    decision = ParseFile(limit_code, out);
    check(decision.verdict == link_code::Verdict::Accepted && decision.length == link_code::CodeLengthMax && out[link_code::CodeLengthMax] == '\0', "код предельной длины принят");

    check(link_code::IsCodeChar('a') && link_code::IsCodeChar('Z') && link_code::IsCodeChar('7') && link_code::IsCodeChar('-') && link_code::IsCodeChar('_')
          && link_code::IsCodeChar('.') && link_code::IsCodeChar('~') && !link_code::IsCodeChar('+') && !link_code::IsCodeChar('/') && !link_code::IsCodeChar('%'), "допустимые знаки кода");

    check(link_code::Parse(nullptr, 0, out).verdict == link_code::Verdict::None && link_code::Parse("abc", 3, nullptr).verdict == link_code::Verdict::Accepted, "пустой указатель текста и буфера не роняют разбор");

    if (g_failed == 0) {
        std::printf("все проверки пройдены (%d)\n", g_checks);
        return 0;
    }
    std::printf("не пройдено проверок: %d из %d\n", g_failed, g_checks);
    return 1;
}
