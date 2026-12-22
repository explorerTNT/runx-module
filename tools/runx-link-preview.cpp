/* Превью экранов RunX Link на компьютере: рисует те же экраны в BMP, чтобы проверить вид без консоли.
   Запуск: tools/runx-link-preview.sh каталог_для_картинок */

#include "../runx-link/source/ui_theme.hpp"
#include "../runx-link/source/ui_views.hpp"

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

using namespace runx::ui;

namespace {

std::vector<std::uint8_t> ReadFile(const char *path) {
    std::ifstream stream(path, std::ios::binary);
    return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
}

/* Кадр записывается как BMP 24 бита: пиксели консоли лежат как R, G, B, A, в файле нужно B, G, R. */
void WriteBmp(const char *path, const std::vector<std::uint32_t> &pixels, int width, int height) {
    const int row_size = (width * 3 + 3) & ~3;
    std::vector<std::uint8_t> file(static_cast<size_t>(54) + static_cast<size_t>(row_size) * static_cast<size_t>(height), 0);
    const std::uint32_t size = static_cast<std::uint32_t>(file.size());
    const auto put32 = [&file](int offset, std::uint32_t value) {
        file[offset] = static_cast<std::uint8_t>(value);
        file[offset + 1] = static_cast<std::uint8_t>(value >> 8);
        file[offset + 2] = static_cast<std::uint8_t>(value >> 16);
        file[offset + 3] = static_cast<std::uint8_t>(value >> 24);
    };
    const auto put16 = [&file](int offset, std::uint16_t value) {
        file[offset] = static_cast<std::uint8_t>(value);
        file[offset + 1] = static_cast<std::uint8_t>(value >> 8);
    };
    file[0] = 'B';
    file[1] = 'M';
    put32(2, size);
    put32(10, 54);
    put32(14, 40);
    put32(18, static_cast<std::uint32_t>(width));
    put32(22, static_cast<std::uint32_t>(height));
    put16(26, 1);
    put16(28, 24);
    put32(34, static_cast<std::uint32_t>(row_size) * static_cast<std::uint32_t>(height));
    put32(38, 2835);
    put32(42, 2835);
    for (int y = 0; y < height; y++) {
        std::uint8_t *row = file.data() + 54 + static_cast<size_t>(height - 1 - y) * static_cast<size_t>(row_size);
        for (int x = 0; x < width; x++) {
            const std::uint32_t pixel = pixels[static_cast<size_t>(y) * static_cast<size_t>(width) + static_cast<size_t>(x)];
            row[x * 3] = static_cast<std::uint8_t>(pixel >> 16);
            row[x * 3 + 1] = static_cast<std::uint8_t>(pixel >> 8);
            row[x * 3 + 2] = static_cast<std::uint8_t>(pixel);
        }
    }
    std::ofstream stream(path, std::ios::binary);
    stream.write(reinterpret_cast<const char *>(file.data()), static_cast<std::streamsize>(file.size()));
    std::printf("%s\n", path);
}

}

int main(int argc, char **argv) {
    if (argc != 3) {
        std::printf("нужно два аргумента: каталог со шрифтами и каталог для картинок\n");
        return 2;
    }

    const std::string font_dir = argv[1];
    const std::string out_dir = argv[2];
    const auto regular = ReadFile((font_dir + "/NotoSans-Regular.ttf").c_str());
    const auto bold = ReadFile((font_dir + "/NotoSans-Bold.ttf").c_str());
    Fonts fonts;
    if (!fonts.Load(regular.data(), regular.size(), bold.data(), bold.size())) {
        std::printf("шрифты не загрузились\n");
        return 1;
    }

    std::vector<std::uint32_t> pixels(static_cast<size_t>(theme::ScreenWidth) * static_cast<size_t>(theme::ScreenHeight));
    Canvas canvas(pixels.data(), theme::ScreenWidth, theme::ScreenHeight, theme::ScreenWidth);
    const PowerView power{78, false};
    const std::string clock = "21:48";

    {
        DrawBackground(canvas);
        DrawTopBar(canvas, fonts, clock, power);
        DrawTitle(canvas, fonts, "RunX Link", "сервер RunX");
        DrawStatus(canvas, fonts, theme::Margin, theme::ContentTop, "Модуль RunX: включён, сборка 0.2.21", theme::Success);
        const RowView rows[] = {
            {"Войти в аккаунт RunX", "ник и пароль", Icon::User, true, true},
            {"Создать аккаунт", "новый ник и пароль", Icon::Plus, false, true},
            {"Что это?", "", Icon::Info, false, true},
        };
        DrawRows(canvas, fonts, theme::ContentTop + 64.0f, rows, 3);
        DrawFooter(canvas, fonts, {{"A", "Выбрать"}, {"B", "Выход"}});
        WriteBmp((out_dir + "/1-home.bmp").c_str(), pixels, theme::ScreenWidth, theme::ScreenHeight);
    }

    {
        DrawBackground(canvas);
        DrawTopBar(canvas, fonts, clock, power);
        DrawTitle(canvas, fonts, "Вход");
        const RowView rows[] = {
            {"Ник", "LinkPlayer", Icon::User, false, false},
            {"Пароль", "••••••••••••", Icon::Key, true, false},
            {"Продолжить", "проверить на сервере", Icon::Check, false, false},
        };
        DrawRows(canvas, fonts, theme::ContentTop, rows, 3);
        DrawFooter(canvas, fonts, {{"A", "Изменить"}, {"B", "Назад"}});
        WriteBmp((out_dir + "/2-login.bmp").c_str(), pixels, theme::ScreenWidth, theme::ScreenHeight);
    }

    {
        DrawProgress(canvas, fonts, "Вход", "Проверяем ник и пароль", "Установлено защищённое соединение с сервером RunX, сертификат проверен.", 0.3f);
        DrawFooter(canvas, fonts, {{"B", "Отмена"}});
        WriteBmp((out_dir + "/3-progress.bmp").c_str(), pixels, theme::ScreenWidth, theme::ScreenHeight);
    }

    {
        /* Экран готовности: слева результат и шаги, справа профили консоли. */
        DrawBackground(canvas);
        DrawTopBar(canvas, fonts, clock, power);
        DrawTitle(canvas, fonts, "Готово", "LinkPlayer");
        const float left_width = 660.0f;
        const float right_x = theme::Margin + left_width + 36.0f;
        const float right_width = static_cast<float>(theme::ScreenWidth) - right_x - theme::Margin;
        float y = theme::ContentTop;
        y += DrawNotice(canvas, fonts, theme::Margin, y, left_width, "Код привязки записан", "Модуль уже принял код.", theme::Success) + 28.0f;
        y += DrawStep(canvas, fonts, theme::Margin, y, left_width, 1, "Закройте программу.", false);
        y += DrawStep(canvas, fonts, theme::Margin, y, left_width, 2, "Настройки, Пользователи, выберите профиль.", false);
        DrawStep(canvas, fonts, theme::Margin, y, left_width, 3, "Нажмите «Вход и привязка» и дождитесь окончания.", false);

        canvas.FillRoundRect(right_x, theme::ContentTop, right_width, theme::FooterCenter - 50.0f - theme::ContentTop, 24.0f, theme::Panel);
        const float text_x = right_x + 32.0f;
        const float text_width = right_width - 64.0f;
        const std::string hint = "Существующий профиль можно выбрать тоже: если консоль не даст его привязать, создайте нового пользователя.";
        const float hint_top = theme::ContentTop + (theme::FooterCenter - 50.0f - theme::ContentTop) - 28.0f
            - fonts.MeasureWrapped(FontStyle::Regular, theme::CaptionSize, text_width, 6.0f, hint);
        float panel_y = theme::ContentTop + 28.0f;
        fonts.Draw(canvas, FontStyle::Bold, theme::RowDetailSize, text_x, panel_y, theme::Text, "Профили консоли");
        panel_y += fonts.LineHeight(FontStyle::Bold, theme::RowDetailSize) + 18.0f;
        const char *names[] = {"Данил", "LinkPlayer", "Test"};
        const float line_height = fonts.LineHeight(FontStyle::Regular, theme::BodySize);
        for (const char *name : names) {
            canvas.FillCircle(text_x + 7.0f, panel_y + line_height * 0.55f, 6.0f, theme::Accent);
            fonts.Draw(canvas, FontStyle::Regular, theme::BodySize, text_x + 28.0f, panel_y, theme::Text, name);
            panel_y += line_height + 14.0f;
        }
        fonts.DrawWrapped(canvas, FontStyle::Regular, theme::CaptionSize, text_x, hint_top, text_width, 6.0f, theme::TextMuted, hint);
        DrawFooter(canvas, fonts, {{"A", "Готово"}});
        WriteBmp((out_dir + "/4-done.bmp").c_str(), pixels, theme::ScreenWidth, theme::ScreenHeight);
    }

    {
        DrawBackground(canvas);
        DrawTopBar(canvas, fonts, clock, power);
        DrawTitle(canvas, fonts, "Вход");
        float y = theme::ContentTop;
        y += DrawNotice(canvas, fonts, theme::Margin, y, theme::ContentWidth, "Неверный ник или пароль",
                        "Проверьте раскладку клавиатуры и попробуйте ещё раз.", theme::Danger) + 24.0f;
        const RowView rows[] = {
            {"Попробовать снова", "", Icon::Check, true, false},
            {"Назад", "", Icon::None, false, false},
        };
        DrawRows(canvas, fonts, y, rows, 2);
        DrawFooter(canvas, fonts, {{"A", "Выбрать"}, {"B", "Назад"}});
        WriteBmp((out_dir + "/5-error.bmp").c_str(), pixels, theme::ScreenWidth, theme::ScreenHeight);
    }

    {
        std::vector<std::uint32_t> icon_pixels(256 * 256);
        Canvas icon(icon_pixels.data(), 256, 256, 256);
        icon.Clear(theme::Background);
        icon.FillRoundRect(0.0f, 0.0f, 256.0f, 256.0f, 56.0f, theme::Accent);
        const float letter = fonts.Measure(FontStyle::Bold, 190.0f, "R");
        const float line = fonts.LineHeight(FontStyle::Bold, 190.0f);
        fonts.Draw(icon, FontStyle::Bold, 190.0f, (256.0f - letter) * 0.5f, (256.0f - line) * 0.5f - 6.0f, theme::OnAccent, "R");
        WriteBmp((out_dir + "/icon.bmp").c_str(), icon_pixels, 256, 256);
    }

    return 0;
}
