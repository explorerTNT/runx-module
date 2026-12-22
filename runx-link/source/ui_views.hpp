/* Экраны: заголовок, строки списка, подсказки кнопок, уведомление, ожидание.
   Функции принимают готовые данные, поэтому те же экраны рисуются превью на компьютере.

   Copyright (c) 2026 RunX Network contributors

   This program is free software; you can redistribute it and/or modify it
   under the terms and conditions of the GNU General Public License,
   version 2, as published by the Free Software Foundation.

   This program is distributed in the hope that it will be useful, but WITHOUT
   ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
   FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
   more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#pragma once
#include "ui_font.hpp"
#include <initializer_list>
#include <string_view>

namespace runx::ui {

    /* Значок в квадратике строки. */
    enum class Icon {
        None,
        User,
        Plus,
        Info,
        Key,
        Check,
        Warning,
        Profile,
    };

    struct RowView {
        std::string_view label;
        std::string_view detail;   /* значение справа, например введённый ник */
        Icon           icon    = Icon::None;
        bool           focused = false;
        bool           chevron = false;   /* стрелка справа: пункт ведёт на другой экран */
        bool           subdued = false;   /* недоступный пункт */
        bool           danger  = false;   /* значок тревожного цвета */
    };

    struct ActionHint {
        std::string_view button;   /* буква кнопки: A, B, + */
        std::string_view text;
    };

    struct PowerView {
        int  battery_percent = -1;   /* -1: заряд неизвестен */
        bool charging        = false;
    };

    void DrawBackground(Canvas &canvas);
    void DrawTopBar(Canvas &canvas, const Fonts &fonts, std::string_view clock, const PowerView &power);
    void DrawTitle(Canvas &canvas, const Fonts &fonts, std::string_view title, std::string_view note = {});

    /* Рисует строки списка одну под другой. Возвращает нижний край списка. */
    float DrawRows(Canvas &canvas, const Fonts &fonts, float top, const RowView *rows, int count);

    /* Строка состояния с цветной точкой, например состояние модуля. Возвращает ширину. */
    float DrawStatus(Canvas &canvas, const Fonts &fonts, float x, float y, std::string_view text, Color color);

    /* Уведомление с цветной полосой слева: ошибка, успех, пояснение. Возвращает высоту. */
    float DrawNotice(
        Canvas &canvas, const Fonts &fonts, float x, float y, float width, std::string_view title, std::string_view body,
        Color accent);

    /* Экран ожидания с вращающимся индикатором. phase меняется от 0 до 1 за оборот. */
    void DrawProgress(
        Canvas &canvas, const Fonts &fonts, std::string_view title, std::string_view heading, std::string_view body, float phase);

    /* Нумерованный шаг с галочкой, если выполнен. Возвращает высоту с отступом снизу. */
    float DrawStep(Canvas &canvas, const Fonts &fonts, float x, float y, float width, int number, std::string_view text, bool done);

    void DrawFooter(Canvas &canvas, const Fonts &fonts, std::initializer_list<ActionHint> hints);

    /* Текст с переносом по словам. Возвращает высоту. */
    float DrawParagraph(
        Canvas &canvas, const Fonts &fonts, FontStyle style, float size, float x, float y, float width, float line_gap,
        Color color, std::string_view text);

}
