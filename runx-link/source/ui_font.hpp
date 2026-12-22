/* Шрифт: загрузка начертаний, кэш глифов, измерение и отрисовка текста.
   Работает на UTF-8, кириллица рисуется штатно. Глифы растрируются один раз и держатся в кэше,
   поэтому перерисовка экрана каждый кадр стоит дёшево. Код не зависит от платформы.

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
#include "ui_canvas.hpp"

#include <cstddef>

#include "stb_truetype.h"
#include <memory>
#include <string>
#include <string_view>

namespace runx::ui {

    enum class FontStyle {
        Regular,
        Bold,
    };

    class Fonts {
        public:
            Fonts();
            ~Fonts();

            Fonts(const Fonts &) = delete;
            Fonts &operator=(const Fonts &) = delete;

            /* Загружает начертания из памяти. Буферы должны жить, пока жив объект. */
            bool Load(
                const std::uint8_t *regular, std::size_t regular_size,
                const std::uint8_t *bold, std::size_t bold_size);

            bool Loaded() const noexcept { return m_loaded[0] && m_loaded[1]; }

            /* Ширина текста в пикселях, без учёта переносов строки. */
            float Measure(FontStyle style, float size, std::string_view text) const;

            /* Высота строки: межстрочный интервал шрифта, масштабированный под размер. */
            float LineHeight(FontStyle style, float size) const;

            /* Рисует строку. x это левый край, y верх строки. Возвращает ширину. */
            float Draw(Canvas &canvas, FontStyle style, float size, float x, float y, Color color, std::string_view text) const;

            /* Рисует текст с переносом по словам внутри ширины width. Возвращает высоту. */
            float DrawWrapped(
                Canvas &canvas, FontStyle style, float size, float x, float y, float width, float line_gap, Color color,
                std::string_view text) const;

            /* Высота текста с тем же переносом, без рисования. */
            float MeasureWrapped(FontStyle style, float size, float width, float line_gap, std::string_view text) const;

            /* Обрезает текст многоточием, чтобы он уложился в ширину. */
            std::string Ellipsize(FontStyle style, float size, std::string_view text, float width) const;

        private:
            struct Glyph {
                bool valid = false;
                int width = 0;
                int height = 0;
                int offset_x = 0;
                int offset_y = 0;
                float advance = 0.0f;
                std::unique_ptr<std::uint8_t[]> bits;
            };

            struct Slot {
                std::uint32_t key = 0;
                Glyph glyph;
            };

            static constexpr int StyleCount    = 2;
            static constexpr int CacheEntries  = 1024;
            static constexpr std::uint32_t EmptyKey = 0xFFFFFFFFu;

            /* Высота строки над базовой линией для размера. */
            float Ascent(FontStyle style, float size) const;

            /* Раскладывает текст по строкам и отдаёт каждую строку обратному вызову. Возвращает число строк. */
            template <typename Line>
            int LayoutLines(FontStyle style, float size, float width, std::string_view text, Line line) const;

            const Glyph &GlyphFor(FontStyle style, float size, char32_t codepoint) const;

            stbtt_fontinfo m_info[StyleCount]{};
            bool m_loaded[StyleCount]{};
            mutable Slot m_cache[CacheEntries];
    };

    /* Читает один знак из UTF-8. При ошибке возвращает знак вопроса и сдвигает на один байт. */
    inline char32_t DecodeUtf8(std::string_view text, std::size_t &position) {
        const auto first = static_cast<std::uint8_t>(text[position++]);
        if (first < 0x80u) {
            return first;
        }
        int following = 0;
        char32_t codepoint = 0;
        if ((first & 0xE0u) == 0xC0u) {
            following = 1;
            codepoint = first & 0x1Fu;
        } else if ((first & 0xF0u) == 0xE0u) {
            following = 2;
            codepoint = first & 0x0Fu;
        } else if ((first & 0xF8u) == 0xF0u) {
            following = 3;
            codepoint = first & 0x07u;
        } else {
            return U'?';
        }
        if (position + static_cast<std::size_t>(following) > text.size()) {
            return U'?';
        }
        for (int index = 0; index < following; index++) {
            const auto next = static_cast<std::uint8_t>(text[position]);
            if ((next & 0xC0u) != 0x80u) {
                return U'?';
            }
            codepoint = (codepoint << 6) | (next & 0x3Fu);
            position++;
        }
        return codepoint;
    }

}
