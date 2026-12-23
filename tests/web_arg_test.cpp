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
#include <string>
#include <vector>
using namespace ams::runx::web_arg;
using namespace ams::runx;

static int failures = 0;
static void check(bool ok, const char *what) { if (!ok) { failures++; std::printf("СБОЙ: %s\n", what); } else std::printf("ок: %s\n", what); }

static void put16(std::vector<uint8_t> &b, uint16_t v) { b.push_back(v & 0xFF); b.push_back(v >> 8); }
static void put32(std::vector<uint8_t> &b, uint32_t v) { put16(b, v & 0xFFFF); put16(b, v >> 16); }

static const char * const NintendoHost = "accounts.nintendo.com";
static const char *g_replacement = "runx.91.199.147.209.sslip.io";

/* Решение по имени для проверки: только точное совпадение с именем Nintendo заменяется. */
static HostRule Resolve(void *, const char *host, size_t host_size, const char **out) {
    if (host_size == std::strlen(NintendoHost) && std::memcmp(host, NintendoHost, host_size) == 0) {
        *out = g_replacement;
        return HostRule::Replace;
    }
    return HostRule::Keep;
}

/* Хранилище аргументов: вид апплета 2 (вход в аккаунт), запись типа 0x1A размером 1 и запись адреса. */
static std::vector<uint8_t> MakeStorage(const char *url, size_t capacity) {
    std::vector<uint8_t> b;
    put16(b, 2); put16(b, 0); put32(b, 2);
    put16(b, 0x1A); put16(b, 1); put32(b, 0); b.push_back(1);
    put16(b, 0x1); put16(b, static_cast<uint16_t>(capacity)); put32(b, 0);
    const size_t start = b.size();
    for (const char *p = url; *p; p++) b.push_back(static_cast<uint8_t>(*p));
    while (b.size() - start < capacity) b.push_back(0);
    return b;
}

static const char *UrlOf(const std::vector<uint8_t> &b) {
    return reinterpret_cast<const char *>(b.data() + HeaderSize + EntryHeaderSize + 1 + EntryHeaderSize);
}

static bool SameAs(std::vector<uint8_t> actual, const char *expected, size_t capacity) {
    std::vector<uint8_t> want = MakeStorage(expected, capacity);
    return actual.size() == want.size() && std::memcmp(actual.data(), want.data(), want.size()) == 0;
}

static void TestReplacement() {
    const char *url = "https://accounts.nintendo.com/connect/1.0.0/authorize?state=abc";
    const char *expected = "https://runx.91.199.147.209.sslip.io/connect/1.0.0/authorize?state=abc";
    const size_t length = std::strlen(url);
    const ptrdiff_t delta = static_cast<ptrdiff_t>(std::strlen(g_replacement)) - static_cast<ptrdiff_t>(std::strlen(NintendoHost));
    const size_t capacity = length + 40;

    /* Новое имя длиннее: хвост сдвигается, запись в конце дополнена нулями, прочие записи не тронуты. */
    std::vector<uint8_t> b = MakeStorage(url, capacity);
    std::vector<uint8_t> original = b;
    char host[HostTextMax];
    check(CopyHost(b.data(), b.size(), Parse(b.data(), b.size()), host, sizeof(host)) && std::strcmp(host, NintendoHost) == 0, "имя сервера из адреса скопировано");
    Block block = Parse(b.data(), b.size());
    ReplaceReport report = ReplacePageHost(b.data(), b.size(), block, Resolve, nullptr);
    check(report.status == ReplaceStatus::Replaced && report.old_length == length && report.new_length == std::strlen(expected)
          && report.capacity == capacity && report.delta == delta, "длинное имя: отчёт о замене");
    check(std::strcmp(UrlOf(b), expected) == 0, "длинное имя: адрес после замены");
    check(SameAs(b, expected, capacity), "длинное имя: блок совпадает с образцом, включая нули после строки");
    check(b[HeaderSize + EntryHeaderSize] == 1 && b[HeaderSize + EntryHeaderSize + 1 + EntryHeaderSize + 8 + report.new_length] == 0, "длинное имя: соседняя запись и завершающий ноль");
    check(std::memcmp(b.data(), original.data(), HeaderSize + EntryHeaderSize + 1 + EntryHeaderSize) == 0, "длинное имя: заголовки и соседняя запись не изменились");
    (void)block;

    /* Ровно помещается: нуль встаёт на последний байт записи. */
    std::vector<uint8_t> exact = MakeStorage(url, static_cast<size_t>(static_cast<ptrdiff_t>(length) + delta + 1));
    report = ReplacePageHost(exact.data(), exact.size(), Parse(exact.data(), exact.size()), Resolve, nullptr);
    check(report.status == ReplaceStatus::Replaced && exact[exact.size() - 1] == 0 && exact[exact.size() - 2] == 'c', "новое имя помещается впритык");

    /* Не помещается ни на знак: адрес остаётся прежним, блок побайтно не меняется. */
    std::vector<uint8_t> tight = MakeStorage(url, static_cast<size_t>(static_cast<ptrdiff_t>(length) + delta));
    std::vector<uint8_t> tight_original = tight;
    report = ReplacePageHost(tight.data(), tight.size(), Parse(tight.data(), tight.size()), Resolve, nullptr);
    check(report.status == ReplaceStatus::TooLong && std::strcmp(UrlOf(tight), url) == 0 && tight == tight_original, "новое имя не помещается: адрес не тронут");

    /* Имя короче: хвост сдвигается влево, после нуля не остаётся прежних знаков. */
    g_replacement = "runx.test";
    std::vector<uint8_t> shorter = MakeStorage("https://accounts.nintendo.com/a/b?c=d", 64);
    report = ReplacePageHost(shorter.data(), shorter.size(), Parse(shorter.data(), shorter.size()), Resolve, nullptr);
    check(report.status == ReplaceStatus::Replaced && report.delta < 0 && SameAs(shorter, "https://runx.test/a/b?c=d", 64), "короткое имя: блок совпадает с образцом");
    g_replacement = "runx.91.199.147.209.sslip.io";

    /* Имя той же длины. */
    const std::string same(std::strlen(NintendoHost), 'b');
    g_replacement = same.c_str();
    std::vector<uint8_t> equal = MakeStorage(url, capacity);
    report = ReplacePageHost(equal.data(), equal.size(), Parse(equal.data(), equal.size()), Resolve, nullptr);
    check(report.status == ReplaceStatus::Replaced && report.delta == 0 && SameAs(equal, ("https://" + same + "/connect/1.0.0/authorize?state=abc").c_str(), capacity), "имя той же длины");
    g_replacement = "runx.91.199.147.209.sslip.io";

    /* Порт, адрес без пути, то же имя внутри параметров запроса (адрес возврата не трогается). */
    std::vector<uint8_t> port = MakeStorage("https://accounts.nintendo.com:8443/x?y=1", 64);
    ReplacePageHost(port.data(), port.size(), Parse(port.data(), port.size()), Resolve, nullptr);
    check(std::strcmp(UrlOf(port), "https://runx.91.199.147.209.sslip.io:8443/x?y=1") == 0, "имя с портом");
    std::vector<uint8_t> bare = MakeStorage("https://accounts.nintendo.com", 48);
    ReplacePageHost(bare.data(), bare.size(), Parse(bare.data(), bare.size()), Resolve, nullptr);
    check(SameAs(bare, "https://runx.91.199.147.209.sslip.io", 48), "адрес из одного имени");
    std::vector<uint8_t> query = MakeStorage("https://accounts.nintendo.com/a?r=https://accounts.nintendo.com/cb", 96);
    ReplacePageHost(query.data(), query.size(), Parse(query.data(), query.size()), Resolve, nullptr);
    check(std::strcmp(UrlOf(query), "https://runx.91.199.147.209.sslip.io/a?r=https://accounts.nintendo.com/cb") == 0, "имя внутри параметров запроса не меняется");

    /* Две записи адреса: меняется только первая, вторая побайтно прежняя. */
    std::vector<uint8_t> twice = MakeStorage(url, 96);
    twice[0] = 3;
    const size_t second = twice.size();
    put16(twice, 0x1); put16(twice, 96); put32(twice, 0);
    for (const char *p = url; *p; p++) twice.push_back(static_cast<uint8_t>(*p));
    while (twice.size() - second < EntryHeaderSize + 96) twice.push_back(0);
    std::vector<uint8_t> twice_original = twice;
    report = ReplacePageHost(twice.data(), twice.size(), Parse(twice.data(), twice.size()), Resolve, nullptr);
    check(report.status == ReplaceStatus::Replaced && std::strcmp(UrlOf(twice), expected) == 0
          && std::memcmp(twice.data() + second, twice_original.data() + second, twice.size() - second) == 0, "две записи адреса: заменена первая");

    /* Повторная замена того же блока ничего не делает. */
    std::vector<uint8_t> again = b;
    report = ReplacePageHost(again.data(), again.size(), Parse(again.data(), again.size()), Resolve, nullptr);
    check(report.status == ReplaceStatus::Kept && again == b, "повторная замена не меняет блок");

    /* Всё, что вызывает сомнение, оставляет блок побайтно прежним. */
    struct Case { const char *name; const char *url; ReplaceStatus status; };
    const Case cases[] = {
        {"обычный http", "http://accounts.nintendo.com/x", ReplaceStatus::NotAddress},
        {"имя без правил замены", "https://example.org/x", ReplaceStatus::Kept},
        {"имя с посторонним началом", "https://xaccounts.nintendo.com/", ReplaceStatus::Kept},
        {"имя с данными пользователя", "https://user@accounts.nintendo.com/", ReplaceStatus::NotAddress},
        {"имя со служебным знаком", "https://accounts.nintendo.com\\/x", ReplaceStatus::NotAddress},
        {"адрес без имени", "https:///path", ReplaceStatus::NotAddress},
        {"другая схема", "ftp://accounts.nintendo.com/x", ReplaceStatus::NotAddress},
    };
    for (const Case &item : cases) {
        std::vector<uint8_t> c = MakeStorage(item.url, 64);
        std::vector<uint8_t> before = c;
        report = ReplacePageHost(c.data(), c.size(), Parse(c.data(), c.size()), Resolve, nullptr);
        check(report.status == item.status && c == before, item.name);
    }

    /* Строка без нуля в записи. */
    std::vector<uint8_t> unterminated = MakeStorage("https://accounts.nintendo.com/xxxxxxxx", 40);
    std::memset(unterminated.data() + HeaderSize + EntryHeaderSize + 1 + EntryHeaderSize, 'x', 40);
    std::vector<uint8_t> filled = unterminated;
    report = ReplacePageHost(unterminated.data(), unterminated.size(), Parse(unterminated.data(), unterminated.size()), Resolve, nullptr);
    check(report.status == ReplaceStatus::NoTerminator && unterminated == filled, "строка адреса не закончена нулём");

    /* Блок, разобранный не полностью, и блок без записи адреса. */
    std::vector<uint8_t> broken = MakeStorage(url, capacity);
    broken[HeaderSize + EntryHeaderSize + 1 + 2] = 0xFF; /* Размер записи адреса больше блока. */
    std::vector<uint8_t> broken_original = broken;
    report = ReplacePageHost(broken.data(), broken.size(), Parse(broken.data(), broken.size()), Resolve, nullptr);
    check(report.status == ReplaceStatus::NotStorage && broken == broken_original, "блок с записью за границами не трогается");
    std::vector<uint8_t> empty(8, 0);
    report = ReplacePageHost(empty.data(), empty.size(), Parse(empty.data(), empty.size()), Resolve, nullptr);
    check(report.status == ReplaceStatus::NotAddress, "блок без записей");
    report = ReplacePageHost(b.data(), b.size(), Parse(b.data(), b.size()), nullptr, nullptr);
    check(report.status == ReplaceStatus::NotStorage, "нет решающей функции");
    check(!CopyHost(broken.data(), broken.size(), Parse(broken.data(), broken.size()), host, sizeof(host)) && host[0] == '\0', "имя не копируется из неполного блока");
    check(CopyHost(port.data(), port.size(), Parse(port.data(), port.size()), host, 8) == false, "имя не помещается в буфер");
}

static void TestDiagnostics() {
    /* Остановка разбора: номер, тип, размер и смещение записи. */
    std::vector<uint8_t> b;
    put16(b, 3); put16(b, 0); put32(b, 0);
    put16(b, 0x6874); put16(b, 0x7074); put32(b, 0);
    for (int i = 0; i < 8; i++) b.push_back(0x61);
    Block block = Parse(b.data(), b.size());
    check(block.layout == Layout::EntryDataOutside && block.stop_index == 1 && block.stop_type == 0x6874 && block.stop_size == 0x7074 && block.stop_offset == HeaderSize,
          "остановка: поля записи, на которой разбор прекратился");
    std::vector<uint8_t> header_only(b.begin(), b.begin() + 16);
    block = Parse(header_only.data(), header_only.size());
    check(block.layout == Layout::EntryDataOutside && block.stop_index == 1 && block.entry_count == 0, "остановка на первой записи: разобранных записей нет");
    block = Parse(b.data(), 12);
    check(block.layout == Layout::EntryHeaderOutside && block.stop_index == 1 && block.stop_offset == 8, "остановка: заголовок записи за границами");

    /* Карта текста блока, который не является хранилищем аргументов. */
    std::vector<uint8_t> raw;
    put32(raw, 7); put32(raw, 0);
    const char *address = "https://accounts.nintendo.com/connect/1.0.0/authorize?session=secret";
    for (const char *p = address; *p; p++) raw.push_back(static_cast<uint8_t>(*p));
    raw.push_back(0);
    while (raw.size() < 0x80) raw.push_back(0);
    for (int i = 0; i < 0x20; i++) raw.push_back(0xAB);
    for (const char *p = "ab"; *p; p++) raw.push_back(static_cast<uint8_t>(*p));
    raw.push_back(0);
    for (const char *p = "tail"; *p; p++) raw.push_back(static_cast<uint8_t>(*p)); /* До конца блока, без нуля. */
    TextRun runs[TextRunMax];
    const size_t count = FindTextRuns(raw.data(), raw.size(), runs, TextRunMax);
    char text[AddressTextMax];
    check(count == 2 && runs[0].offset == 8 && runs[0].length == std::strlen(address) && runs[0].terminated, "карта текста: адрес с нулём");
    check(runs[1].offset == 0x80 + 0x20 + 3 && runs[1].length == 4 && !runs[1].terminated, "карта текста: фрагмент до конца блока");
    check(Describe(raw.data() + runs[0].offset, runs[0].length, text, sizeof(text)) == Text::Address
          && std::strcmp(text, "https://accounts.nintendo.com/connect/1.0.0/authorize") == 0, "карта текста: параметры запроса отрезаны");
    check(FindTextRuns(raw.data(), raw.size(), runs, 1) == 1 && FindTextRuns(nullptr, 8, runs, TextRunMax) == 0, "карта текста: предел числа фрагментов и нулевые данные");
}

/* Правило адреса страницы: шаблон и хвост прежнего адреса. */
static PageDecision ResolveTemplate(void *context, const char *host, size_t host_size) {
    static_cast<void>(context);
    static_cast<void>(host_size);
    struct Item { const char *host; const char *template_text; PageTail tail; };
    static const Item items[] = {
        {"accounts.nintendo.com", "http://runx.google.com/search", PageTail::Query},
        {"shop.example.test", "http://runx.example.test", PageTail::PathQuery},
        {"fixed.example.test", "http://runx.example.test/landing", PageTail::None},
        {"short.example.test", "http://runx.google.com/search", PageTail::Query},
        {"eshop.nintendo.net", "http://runx.nintendo.com/switch", PageTail::None},
    };
    for (const Item &item : items) {
        if (std::strlen(item.host) == host_size && std::memcmp(host, item.host, host_size) == 0) {
            return PageDecision{true, PageRule::Template, item.tail, item.template_text};
        }
    }
    return PageDecision{false, PageRule::Host, PageTail::None, nullptr};
}

static void TestPageTemplate() {
    const char *url = "https://accounts.nintendo.com/connect/1.0.0/authorize?client_id=abc&state=s";
    std::vector<uint8_t> b = MakeStorage(url, 256);
    ReplaceReport report = ReplacePageAddress(b.data(), b.size(), Parse(b.data(), b.size()), ResolveTemplate, nullptr);
    check(report.status == ReplaceStatus::Replaced && std::strcmp(UrlOf(b), "http://runx.google.com/search?client_id=abc&state=s") == 0
          && report.new_length == std::strlen("http://runx.google.com/search?client_id=abc&state=s"), "шаблон со строкой запроса");
    check(SameAs(b, "http://runx.google.com/search?client_id=abc&state=s", 256), "шаблон: запись после строки заполнена нулями");

    /* Без строки запроса знак вопроса ставится всё равно. */
    std::vector<uint8_t> bare = MakeStorage("https://accounts.nintendo.com/authorize", 128);
    report = ReplacePageAddress(bare.data(), bare.size(), Parse(bare.data(), bare.size()), ResolveTemplate, nullptr);
    check(report.status == ReplaceStatus::Replaced && std::strcmp(UrlOf(bare), "http://runx.google.com/search?") == 0, "шаблон без строки запроса");

    /* Хвост «*»: путь со строкой запроса, порт отбрасывается вместе с прежним именем. */
    std::vector<uint8_t> shop = MakeStorage("https://shop.example.test:8443/ashigaru/page?a=1", 128);
    report = ReplacePageAddress(shop.data(), shop.size(), Parse(shop.data(), shop.size()), ResolveTemplate, nullptr);
    check(report.status == ReplaceStatus::Replaced && std::strcmp(UrlOf(shop), "http://runx.example.test/ashigaru/page?a=1") == 0, "шаблон с путём и строкой запроса");

    /* Фиксированный шаблон, http в прежнем адресе, отказы. */
    std::vector<uint8_t> fixed = MakeStorage("http://fixed.example.test/anything", 96);
    report = ReplacePageAddress(fixed.data(), fixed.size(), Parse(fixed.data(), fixed.size()), ResolveTemplate, nullptr);
    check(report.status == ReplaceStatus::Replaced && std::strcmp(UrlOf(fixed), "http://runx.example.test/landing") == 0, "фиксированный шаблон из адреса по http");
    std::vector<uint8_t> tight = MakeStorage("http://fixed.example.test/a", 30);
    std::vector<uint8_t> tight_original = tight;
    report = ReplacePageAddress(tight.data(), tight.size(), Parse(tight.data(), tight.size()), ResolveTemplate, nullptr);
    check(report.status == ReplaceStatus::TooLong && tight == tight_original, "шаблон не помещается: адрес прежний");
    std::vector<uint8_t> other = MakeStorage("https://example.org/x?y=1", 64);
    std::vector<uint8_t> other_original = other;
    report = ReplacePageAddress(other.data(), other.size(), Parse(other.data(), other.size()), ResolveTemplate, nullptr);
    check(report.status == ReplaceStatus::Kept && other == other_original, "правила нет: адрес прежний");
    check(ReplacePageAddress(nullptr, 8, Parse(nullptr, 8), ResolveTemplate, nullptr).status == ReplaceStatus::NotStorage, "нулевой блок");

    /* Шаблон длиннее начала прежнего адреса: строка запроса сдвигается вправо, а не затирается шаблоном. */
    std::vector<uint8_t> short_url = MakeStorage("https://short.example.test/?x=1&y=2", 96);
    report = ReplacePageAddress(short_url.data(), short_url.size(), Parse(short_url.data(), short_url.size()), ResolveTemplate, nullptr);
    check(report.status == ReplaceStatus::Replaced && std::strcmp(UrlOf(short_url), "http://runx.google.com/search?x=1&y=2") == 0
          && report.new_length == std::strlen("http://runx.google.com/search?x=1&y=2"), "шаблон длиннее прежнего адреса");

    /* Начало адреса до знака вопроса для журнала. */
    char head[AddressTextMax];
    check(CopyAddressHead(reinterpret_cast<const uint8_t *>("http://runx.google.com/search?secret=1"), 64, head, sizeof(head)) == std::strlen("http://runx.google.com/search")
          && std::strcmp(head, "http://runx.google.com/search") == 0, "адрес без параметров запроса");
    check(CopyAddressHead(reinterpret_cast<const uint8_t *>("https://a.b/c"), 12, head, 8) == 7 && std::strcmp(head, "https:/") == 0, "длина описания ограничена");
    check(CopyAddressHead(nullptr, 8, head, sizeof(head)) == 0 && head[0] == '\0', "нет адреса");
}

/* Хранилище вида «магазин» (1): адрес без схемы в записи типа 0x2, затем записи 0x1B, 0x3 и 0xE. */
static std::vector<uint8_t> MakeShopStorage(const char *address, size_t capacity, uint32_t kind = AppletKindShop) {
    std::vector<uint8_t> b;
    put16(b, 4); put16(b, 0); put32(b, kind);
    put16(b, ShopUrlEntryType); put16(b, static_cast<uint16_t>(capacity)); put32(b, 0);
    for (const char *p = address; *p; p++) b.push_back(static_cast<uint8_t>(*p));
    while (b.size() < HeaderSize + EntryHeaderSize + capacity) b.push_back(0);
    put16(b, 0x1B); put16(b, 4); put32(b, 0); put32(b, 0x01020304);
    put16(b, CallbackUrlEntryType); put16(b, 0x40); put32(b, 0);
    const size_t callback = b.size();
    for (const char *p = "eshop://r"; *p; p++) b.push_back(static_cast<uint8_t>(*p));
    b.push_back(0);
    while (b.size() < callback + 0x40) b.push_back(0);
    put16(b, 0xE); put16(b, 16); put32(b, 0);
    for (int i = 0; i < 16; i++) b.push_back(0xAB);
    return b;
}

/* Правило замены имени для адреса страницы: имя Nintendo заменяется, адрес со схемой сохраняется. */
static PageDecision ResolvePageHost(void *, const char *host, size_t host_size) {
    if (host_size == std::strlen(NintendoHost) && std::memcmp(host, NintendoHost, host_size) == 0) {
        return PageDecision{true, PageRule::Host, PageTail::None, g_replacement};
    }
    return PageDecision{false, PageRule::Host, PageTail::None, nullptr};
}

static const char *ShopAddressOf(const std::vector<uint8_t> &b) {
    return reinterpret_cast<const char *>(b.data() + HeaderSize + EntryHeaderSize);
}

/* Адрес магазина без схемы заменяется только шаблоном правила адреса страницы. */
static void TestShopAddress() {
    const char *address = "eshop.nintendo.net/nintendo/switch/home?lang=ru";
    std::vector<uint8_t> b = MakeShopStorage(address, 0x100);
    char host[HostTextMax];
    check(CopyHost(b.data(), b.size(), Parse(b.data(), b.size()), host, sizeof(host)) && std::strcmp(host, "eshop.nintendo.net") == 0, "магазин: имя сервера из адреса без схемы");
    ReplaceReport report = ReplacePageAddress(b.data(), b.size(), Parse(b.data(), b.size()), ResolveTemplate, nullptr);
    check(report.status == ReplaceStatus::Replaced && report.old_length == std::strlen(address)
          && report.new_length == std::strlen("http://runx.nintendo.com/switch"), "магазин: отчёт о замене");
    check(std::strcmp(ShopAddressOf(b), "http://runx.nintendo.com/switch") == 0, "магазин: адрес заменён страницей RunX по http");

    /* После строки нули до конца записи, прочие записи не тронуты. */
    bool zeros = true;
    for (size_t index = HeaderSize + EntryHeaderSize + report.new_length + 1; index < HeaderSize + EntryHeaderSize + 0x100; index++) {
        zeros = zeros && b[index] == 0;
    }
    const std::vector<uint8_t> pristine = MakeShopStorage(address, 0x100);
    const size_t rest = HeaderSize + EntryHeaderSize + 0x100;
    check(zeros && b.size() == pristine.size() && std::memcmp(b.data() + rest, pristine.data() + rest, b.size() - rest) == 0, "магазин: запись дополнена нулями, прочие записи на месте");

    /* Хвост «*»: путь и строка запроса прежнего адреса сохраняются. */
    std::vector<uint8_t> tail = MakeShopStorage("shop.example.test:8443/ashigaru/page?a=1", 0x100);
    report = ReplacePageAddress(tail.data(), tail.size(), Parse(tail.data(), tail.size()), ResolveTemplate, nullptr);
    check(report.status == ReplaceStatus::Replaced && std::strcmp(ShopAddressOf(tail), "http://runx.example.test/ashigaru/page?a=1") == 0, "магазин: шаблон с путём и строкой запроса");

    /* Правило замены имени адресу без схемы не подходит: адрес прежний. */
    std::vector<uint8_t> name_only = MakeShopStorage("accounts.nintendo.com/x", 0x100);
    const std::vector<uint8_t> name_original = name_only;
    report = ReplacePageAddress(name_only.data(), name_only.size(), Parse(name_only.data(), name_only.size()), ResolvePageHost, nullptr);
    check(report.status == ReplaceStatus::NotAddress && name_only == name_original, "магазин: правило замены имени не меняет адрес без схемы");

    /* Не вид «магазин»: запись типа 0x2 не считается адресом (так запускается меню NSO с пустой записью). */
    std::vector<uint8_t> other_kind = MakeShopStorage("eshop.nintendo.net/x", 0x100, 8);
    const std::vector<uint8_t> other_original = other_kind;
    report = ReplacePageAddress(other_kind.data(), other_kind.size(), Parse(other_kind.data(), other_kind.size()), ResolveTemplate, nullptr);
    check(report.status == ReplaceStatus::NotAddress && other_kind == other_original && FindPageEntry(Parse(other_kind.data(), other_kind.size())) == nullptr, "вид не «магазин»: запись 0x2 не адрес");

    /* Пустая запись адреса и правила для имени нет: адрес прежний. */
    std::vector<uint8_t> empty = MakeShopStorage("", 0x100);
    report = ReplacePageAddress(empty.data(), empty.size(), Parse(empty.data(), empty.size()), ResolveTemplate, nullptr);
    check(report.status == ReplaceStatus::NotAddress, "магазин: пустой адрес не меняется");
    std::vector<uint8_t> unknown = MakeShopStorage("example.org/a", 0x100);
    const std::vector<uint8_t> unknown_original = unknown;
    report = ReplacePageAddress(unknown.data(), unknown.size(), Parse(unknown.data(), unknown.size()), ResolveTemplate, nullptr);
    check(report.status == ReplaceStatus::Kept && unknown == unknown_original, "магазин: правила для имени нет");

    /* Запись типа 0x1 имеет преимущество перед записью магазина. */
    std::vector<uint8_t> both;
    put16(both, 2); put16(both, 0); put32(both, AppletKindShop);
    put16(both, UrlEntryType); put16(both, 128); put32(both, 0);
    for (const char *p = "https://accounts.nintendo.com/authorize?state=s"; *p; p++) both.push_back(static_cast<uint8_t>(*p));
    both.push_back(0);
    while (both.size() < HeaderSize + EntryHeaderSize + 128) both.push_back(0);
    put16(both, ShopUrlEntryType); put16(both, 64); put32(both, 0);
    for (const char *p = "eshop.nintendo.net/x"; *p; p++) both.push_back(static_cast<uint8_t>(*p));
    both.push_back(0);
    while (both.size() < HeaderSize + EntryHeaderSize + 128 + EntryHeaderSize + 64) both.push_back(0);
    report = ReplacePageAddress(both.data(), both.size(), Parse(both.data(), both.size()), ResolveTemplate, nullptr);
    check(report.status == ReplaceStatus::Replaced && std::strcmp(ShopAddressOf(both), "http://runx.google.com/search?state=s") == 0
          && std::strcmp(reinterpret_cast<const char *>(both.data() + HeaderSize + EntryHeaderSize + 128 + EntryHeaderSize), "eshop.nintendo.net/x") == 0, "магазин: запись 0x1 раньше записи 0x2");
}

/* Вид текста без значений: ряды букв и цифр с числом, разделители собой, прочее знаком вопроса. */
static void TestShape() {
    char shape[64];
    const uint8_t *host_path = reinterpret_cast<const uint8_t *>("hac.lp1.savanna.srv.nintendo.net/ashigaru/x1");
    check(DescribeShape(host_path, 64, shape, sizeof(shape)) && std::strcmp(shape, "a3.a20.a7.a3.a8.a3/a8/a0") == 0, "вид текста: имя с путём");
    const uint8_t *leading_slash = reinterpret_cast<const uint8_t *>("/nintendo/switch/20");
    check(DescribeShape(leading_slash, 32, shape, sizeof(shape)) && std::strcmp(shape, "/a8/a6/02") == 0, "вид текста: путь с косой черты");
    const uint8_t *punctuation = reinterpret_cast<const uint8_t *>("A-b_C?x=%20&y");
    check(DescribeShape(punctuation, 32, shape, sizeof(shape)) && std::strcmp(shape, "a-a_a?a=?02&a") == 0, "вид текста: знаки и проценты");
    check(!DescribeShape(reinterpret_cast<const uint8_t *>(""), 8, shape, sizeof(shape)), "вид текста: пустой текст");
    check(!DescribeShape(nullptr, 8, shape, sizeof(shape)) && shape[0] == '\0', "вид текста: нет данных");
    check(!DescribeShape(host_path, 64, shape, 4) && std::strlen(shape) < 4 && !DescribeShape(host_path, 64, shape, 0) && !DescribeShape(host_path, 64, nullptr, 8), "вид текста: не помещается в буфер");
    uint8_t long_text[200];
    for (int i = 0; i < 199; i++) long_text[i] = 'a';
    long_text[199] = 0;
    check(DescribeShape(long_text, 200, shape, sizeof(shape)) && std::strcmp(shape, "a96") == 0, "вид текста: описывается начало текста");
}

/* Ответ апплета списком записей превращается в структуру, запросы блока переводятся в системный режим. */
static void TestReplyAndSystemMode() {
    const char *callback = "nintendo://account.nx.sys?code=abc&state=s";
    std::vector<uint8_t> reply;
    put16(reply, 2); put16(reply, 0); put32(reply, AppletKindWeb);
    put16(reply, ExitReasonEntryType); put16(reply, 4); put32(reply, 0); put32(reply, 3);
    put16(reply, LastUrlEntryType); put16(reply, static_cast<uint16_t>(std::strlen(callback) + 1)); put32(reply, 0);
    for (const char *p = callback; *p; p++) reply.push_back(static_cast<uint8_t>(*p));
    reply.push_back(0);
    reply.resize(0x2000);

    TlvReply parsed{};
    check(ParseTlvReply(reply.data(), reply.size(), &parsed) && parsed.exit_reason == 3 && parsed.has_url
          && std::strcmp(reinterpret_cast<const char *>(reply.data() + parsed.url_offset), callback) == 0, "ответ списком записей разобран");

    std::vector<uint8_t> common(0x2000, 0xAB);
    const size_t written = BuildCommonReply(common.data(), common.size(), parsed.exit_reason, reply.data() + parsed.url_offset, parsed.url_size);
    bool zeros = true;
    for (size_t index = CommonReplySize; index < common.size(); index++) {
        zeros = zeros && common[index] == 0;
    }
    check(written == common.size() && Read32(common.data()) == 3 && Read32(common.data() + 4) == 0
          && std::strcmp(reinterpret_cast<const char *>(common.data() + CommonReplyUrlOffset), callback) == 0
          && Read32(common.data() + CommonReplyUrlOffset + CommonReplyUrlSize) == std::strlen(callback) + 1
          && Read32(common.data() + CommonReplyUrlOffset + CommonReplyUrlSize + 4) == 0 && zeros, "структура ответа собрана, остаток нули");

    std::string long_url(CommonReplyUrlSize + 100, 'x');
    BuildCommonReply(common.data(), common.size(), 1, reinterpret_cast<const uint8_t *>(long_url.c_str()), long_url.size());
    check(Read32(common.data() + CommonReplyUrlOffset + CommonReplyUrlSize) == CommonReplyUrlSize
          && common[CommonReplyUrlOffset + CommonReplyUrlSize - 1] == 0 && common[CommonReplyUrlOffset + CommonReplyUrlSize - 2] == 'x', "длинный адрес обрезается");

    std::vector<uint8_t> plain(CommonReplySize, 0);
    check(!ParseTlvReply(plain.data(), plain.size(), &parsed) && !ParseTlvReply(nullptr, 8, &parsed), "не список записей: ответ оставлен прежним");
    TlvReply empty{};
    std::vector<uint8_t> no_url;
    put16(no_url, 1); put16(no_url, 0); put32(no_url, AppletKindWeb);
    put16(no_url, ExitReasonEntryType); put16(no_url, 4); put32(no_url, 0); put32(no_url, 1);
    no_url.resize(0x2000);
    check(ParseTlvReply(no_url.data(), no_url.size(), &empty) && empty.exit_reason == 1 && !empty.has_url
          && BuildCommonReply(common.data(), common.size(), empty.exit_reason, nullptr, 0) == common.size()
          && Read32(common.data() + CommonReplyUrlOffset + CommonReplyUrlSize) == 1, "ответ без адреса: пустой адрес длиной 1");

    /* Записи системного режима: существующая меняется, недостающие добавляются в конец списка. */
    std::vector<uint8_t> b = MakeStorage("https://accounts.nintendo.com/a?b=c", 96);
    std::vector<uint8_t> larger(8192, 0);
    std::memcpy(larger.data(), b.data(), b.size());
    const Block block = Parse(larger.data(), larger.size());
    check(SetAppletKind(larger.data(), larger.size(), AppletKindWeb) && Parse(larger.data(), larger.size()).kind == AppletKindWeb, "вид апплета изменён");
    ByteEntryReport entry = SetOrAppendByteEntry(larger.data(), larger.size(), block, 0x1A, 1);
    check(entry.status == ByteEntryStatus::Updated && entry.count == 2 && larger[block.entries[0].offset] == 1, "существующая запись изменена");
    entry = SetOrAppendByteEntry(larger.data(), larger.size(), block, NewsFlagEntryType, 1);
    check(entry.status == ByteEntryStatus::Appended && entry.count == 3, "запись флага новостей добавлена");
    const Block after = Parse(larger.data(), larger.size());
    check(after.layout == Layout::Ok && after.entry_count == 3 && after.entries[2].type == NewsFlagEntryType && after.entries[2].size == 1
          && larger[after.entries[2].offset] == 1, "новая запись читается разборщиком");
    check(SetOrAppendByteEntry(larger.data(), b.size() + EntryHeaderSize, block, ShopJumpEntryType, 1).status == ByteEntryStatus::NoRoom
          && SetOrAppendByteEntry(nullptr, 8, block, ShopJumpEntryType, 1).status == ByteEntryStatus::NotStorage, "без места и без блока запись не ставится");
}

/* Параметр строки запроса переносится в ответ привязки в том виде, в каком записан в адресе. */
static void TestQueryParameter() {
    const char *url = "https://example.test/connect/1.0.0/authorize?client_id=abc%201&redirect_uri=nintendo%3A%2F%2Faccount.nx.sys&response_type=session_token_code&scope=nx%20openid%20user&state=St%2FAte-1_~.&nonce=n1#frag";
    char value[QueryValueTextMax];
    size_t length = CopyQueryParameter(reinterpret_cast<const uint8_t *>(url), std::strlen(url), "state", value, sizeof(value));
    check(length == 13 && std::strcmp(value, "St%2FAte-1_~.") == 0, "параметр state скопирован кодированным, без фрагмента");
    length = CopyQueryParameter(reinterpret_cast<const uint8_t *>(url), std::strlen(url), "client_id", value, sizeof(value));
    check(length == 7 && std::strcmp(value, "abc%201") == 0, "первый параметр строки запроса найден");
    length = CopyQueryParameter(reinterpret_cast<const uint8_t *>(url), std::strlen(url), "nonce", value, sizeof(value));
    check(length == 2 && std::strcmp(value, "n1") == 0, "последний параметр перед фрагментом найден");
    check(CopyQueryParameter(reinterpret_cast<const uint8_t *>(url), std::strlen(url), "stat", value, sizeof(value)) == 0 && value[0] == '\0', "частичное совпадение имени не считается");
    check(CopyQueryParameter(reinterpret_cast<const uint8_t *>(url), std::strlen(url), "session_token", value, sizeof(value)) == 0, "имя значения не совпадает с именем параметра");
    check(CopyQueryParameter(reinterpret_cast<const uint8_t *>(url), std::strlen(url), "missing", value, sizeof(value)) == 0, "отсутствующий параметр даёт 0");
    check(CopyQueryParameter(reinterpret_cast<const uint8_t *>(url), std::strlen(url), "state", value, 5) == 0 && value[0] == '\0', "значение не помещается: 0 и пустая строка");
    check(CopyQueryParameter(reinterpret_cast<const uint8_t *>(url), std::strlen(url), "state", nullptr, 16) == 0, "без буфера 0");
    const char *empty = "https://example.test/a?state=&b=1";
    check(CopyQueryParameter(reinterpret_cast<const uint8_t *>(empty), std::strlen(empty), "state", value, sizeof(value)) == 0, "пустое значение даёт 0");
    const char *none = "https://example.test/a/b?x=1";
    check(CopyQueryParameter(reinterpret_cast<const uint8_t *>(none), std::strlen(none), "state", value, sizeof(value)) == 0, "адрес без параметра state");

    const uint8_t callback[] = "nintendo://account.nx.sys";
    check(HasScheme(callback, std::strlen("nintendo://account.nx.sys"), "nintendo") && !HasScheme(callback, 8, "nintendo") && HasScheme(callback, 11, "nintendo"), "схема nintendo распознана");
    const uint8_t https[] = "https://example.test/";
    check(!HasScheme(https, std::strlen("https://example.test/"), "nintendo") && !HasScheme(https, std::strlen("https://example.test/"), "http"), "чужая схема и имя без разделителя не распознаны");
    const uint8_t cut[] = "nintendo:/x";
    check(!HasScheme(cut, std::strlen("nintendo:/x"), "nintendo") && !HasScheme(nullptr, 9, "nintendo"), "обрезанный разделитель и пустой указатель не распознаны");

    /* Имена параметров строки запроса и длины значений: описание для журнала без самих значений. */
    const char *page = "https://accounts.nintendo.com/connect/1.0.0/authorize?client_id=cid&redirect_uri=nintendo%3A%2F%2Faccount.nx.sys&response_type=session_token_code&scope=nx&state=State-1&session_state=Session-1#frag";
    char description[QueryDescriptionMax];
    size_t count = DescribeQueryParameters(reinterpret_cast<const uint8_t *>(page), std::strlen(page), description, sizeof(description));
    check(count == 6 && std::strcmp(description, "client_id (3), redirect_uri (31), response_type (18), scope (2), state (7), session_state (9)") == 0, "имена параметров и длины значений без значений, фрагмент не входит");
    check(DescribeQueryParameters(reinterpret_cast<const uint8_t *>("https://a.b/c"), 14, description, sizeof(description)) == 0 && description[0] == '\0', "адрес без строки запроса");
    check(DescribeQueryParameters(reinterpret_cast<const uint8_t *>("https://a.b/c?x&y=1#z"), 21, description, sizeof(description)) == 2 && std::strcmp(description, "x (без значения), y (1)") == 0, "параметр без значения");
    check(DescribeQueryParameters(reinterpret_cast<const uint8_t *>("https://a.b/c?a=1#z=2"), 21, description, sizeof(description)) == 1 && std::strcmp(description, "a (1)") == 0, "фрагмент в строку запроса не входит");
    check(DescribeQueryParameters(reinterpret_cast<const uint8_t *>("https://a.b/c?%zz=1"), 19, description, sizeof(description)) == 1 && std::strcmp(description, "?zz (1)") == 0, "нечитаемые знаки имени заменены");
    check(DescribeQueryParameters(nullptr, 0, description, sizeof(description)) == 0 && description[0] == '\0', "нет адреса");
    check(DescribeQueryParameters(reinterpret_cast<const uint8_t *>(page), std::strlen(page), nullptr, 0) == 0, "нет буфера");
    char tiny[10];
    count = DescribeQueryParameters(reinterpret_cast<const uint8_t *>(page), std::strlen(page), tiny, sizeof(tiny));
    check(count == 0 && std::strcmp(tiny, "...") == 0, "параметр, не поместившийся в буфер, заменён многоточием");
    char narrow[40];
    count = DescribeQueryParameters(reinterpret_cast<const uint8_t *>(page), std::strlen(page), narrow, sizeof(narrow));
    check(count == 2 && std::strcmp(narrow, "client_id (3), redirect_uri (31)...") == 0, "не поместившийся параметр обрывает список");

    /* Адрес возврата: код авторизации в строке запроса адреса, как отвечает сервер на response_type=code. */
    char state[QueryValueTextMax];
    check(CopyQueryParameter(reinterpret_cast<const uint8_t *>(page), std::strlen(page), "state", state, sizeof(state)) == 7, "state для адреса возврата");
    char reply_url[CommonReplyUrlSize];
    const char *expected = "nintendo://account.nx.sys?code=CODE&state=State-1";
    size_t built = BuildCallback(reply_url, sizeof(reply_url), "nintendo://account.nx.sys", "CODE", state);
    check(built == std::strlen(expected) && std::strcmp(reply_url, expected) == 0, "адрес возврата: код и state в строке запроса");
    built = BuildCallback(reply_url, sizeof(reply_url), "nintendo://account.nx.sys", "CODE", nullptr);
    check(built == 35 && std::strcmp(reply_url, "nintendo://account.nx.sys?code=CODE") == 0, "адрес возврата без state");
    const char *code43 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq";
    built = BuildCallback(reply_url, sizeof(reply_url), "nintendo://account.nx.sys", code43, "");
    check(built == 74 && std::strcmp(reply_url + 31, code43) == 0 && std::strchr(reply_url, '#') == nullptr, "код сервера из 43 знаков помещается, фрагмента в адресе нет");
    check(BuildCallback(reply_url, sizeof(reply_url), "nintendo://account.nx.sys?x", "CODE", nullptr) == 0 && reply_url[0] == '\0', "адрес возврата со строкой запроса не годится");
    check(BuildCallback(reply_url, sizeof(reply_url), "nintendo://account.nx.sys#f", "CODE", nullptr) == 0, "адрес возврата с фрагментом не годится");
    check(BuildCallback(reply_url, sizeof(reply_url), "nintendo://account.nx.sys", "", nullptr) == 0, "без кода адрес не строится");
    check(BuildCallback(reply_url, sizeof(reply_url), "nintendo://account.nx.sys", "CODE", "a&b") == 0, "state с амперсандом не годится");
    check(BuildCallback(reply_url, sizeof(reply_url), "nintendo://account.nx.sys", "CODE", "a#b") == 0, "state с решёткой не годится");
    check(BuildCallback(reply_url, sizeof(reply_url), nullptr, "CODE", nullptr) == 0, "без адреса возврата 0");
    built = BuildCallback(reply_url, 35, "nintendo://account.nx.sys", "CODE", nullptr);
    check(built == 0 && reply_url[0] == '\0', "адрес возврата не помещается: 0 и пустой буфер");
    built = BuildCallback(reply_url, 36, "nintendo://account.nx.sys", "CODE", nullptr);
    check(built == 35, "адрес возврата помещается ровно");
}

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
    check(block.declared_count == 2 && block.kind == 2 && block.entry_count == 2 && block.stop_index == 0, "заголовок");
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

    /* Замена имени сервера в адресе страницы. */
    TestReplacement();
    TestDiagnostics();

    /* Адрес страницы по шаблону правила. */
    TestPageTemplate();

    /* Адрес магазина без схемы заменяется страницей RunX. */
    TestShopAddress();

    /* Вид текста адреса для журнала. */
    TestShape();

    /* Ответ апплета и системный режим. */
    TestReplyAndSystemMode();

    /* Параметры адреса страницы для ответа привязки по коду. */
    TestQueryParameter();

    std::printf(failures == 0 ? "все проверки пройдены\n" : "ошибок: %d\n", failures);
    return failures == 0 ? 0 : 1;
}
