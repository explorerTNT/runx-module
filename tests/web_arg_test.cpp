/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License, version 2, as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
/* Проверка разборщика аргументов запуска веб-апплета обычным компилятором, без консоли.
   Запуск: tools/test-web-arg.sh */
#include "../runx_module/source/runx_web_arg.hpp"
#include <cstdio>
#include <cstring>
#include <vector>
using namespace ams::runx::web_arg;

static int failures = 0;
static void check(bool ok, const char *what) { if (!ok) { failures++; std::printf("СБОЙ: %s\n", what); } else std::printf("ок: %s\n", what); }

static void put16(std::vector<uint8_t> &b, uint16_t v) { b.push_back(v & 0xFF); b.push_back(v >> 8); }
static void put32(std::vector<uint8_t> &b, uint32_t v) { put16(b, v & 0xFFFF); put16(b, v >> 16); }

int main() {
    /* Синтетический блок: вид апплета 2 (вход в аккаунт), адрес с параметрами и запись с бинарными данными. */
    const char *url = "https://example.test/connect/1.0.0/authorize?client_id=secret&state=once";
    std::vector<uint8_t> b;
    put16(b, 2); put16(b, 0); put32(b, 2);
    const size_t url_length = std::strlen(url) + 1;
    put16(b, 1); put16(b, static_cast<uint16_t>(url_length)); put32(b, 0);
    for (const char *p = url; *p; p++) b.push_back(static_cast<uint8_t>(*p));
    b.push_back(0);
    put16(b, 0xE); put16(b, 16); put32(b, 0);
    for (int i = 0; i < 16; i++) b.push_back(0xAB);

    Block block = Parse(b.data(), b.size());
    check(block.layout == Layout::Ok, "разбор синтетического блока");
    check(block.declared_count == 2 && block.kind == 2 && block.entry_count == 2, "заголовок");
    check(block.entries[0].type == 1 && block.entries[0].size == url_length && block.entries[0].offset == 16, "запись 1");
    check(block.entries[1].type == 0xE && block.entries[1].size == 16 && block.entries[1].offset == 24 + url_length, "запись 2");

    char text[AddressTextMax];
    check(Describe(b.data() + block.entries[0].offset, 256, text, sizeof(text)) == Text::Address, "адрес распознан");
    check(std::strcmp(text, "https://example.test/connect/1.0.0/authorize") == 0, "параметры запроса отрезаны");
    check(Describe(b.data() + block.entries[1].offset, 16, text, sizeof(text)) == Text::NotPrintable, "бинарные данные");
    check(Describe(nullptr, 0, text, sizeof(text)) == Text::Empty, "пустые данные");
    check(Describe(reinterpret_cast<const uint8_t *>("just text"), 9, text, sizeof(text)) == Text::NotAddress, "текст без схемы");
    check(Describe(reinterpret_cast<const uint8_t *>("https://a.b/c?x"), 256, text, sizeof(text)) == Text::Address && std::strcmp(text, "https://a.b/c") == 0, "строка до нуля");

    std::vector<uint8_t> short_block(b.begin(), b.begin() + 30);
    check(Parse(short_block.data(), short_block.size()).layout == Layout::EntryDataOutside, "обрезанные данные");
    check(Parse(short_block.data(), 5).layout == Layout::TooSmallForHeader, "обрезанный заголовок");
    check(Parse(nullptr, 8).layout == Layout::TooSmallForHeader, "нулевой указатель");
    std::vector<uint8_t> zero(8, 0);
    check(Parse(zero.data(), zero.size()).layout == Layout::Ok, "блок без записей");
    check(Describe(reinterpret_cast<const uint8_t *>(url), 256, text, 12) == Text::Address && std::strlen(text) == 11, "длина описания ограничена");

    std::printf(failures == 0 ? "все проверки пройдены\n" : "ошибок: %d\n", failures);
    return failures == 0 ? 0 : 1;
}
