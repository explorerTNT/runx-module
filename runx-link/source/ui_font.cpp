/* Шрифт: реализация на stb_truetype. */
#include "ui_font.hpp"
#include <string>

namespace runx::ui {

    namespace {

        constexpr const char *kEllipsis = "\xe2\x80\xa6";

        /* Размер приводится к целому числу пикселей: так кэш не плодит близкие варианты. */
        constexpr std::uint32_t Quantize(float size) {
            return static_cast<std::uint32_t>(size + 0.5f);
        }

        /* Ключ кэша: стиль в старшем бите, размер в следующих семи битах, знак в остальных. */
        constexpr std::uint32_t MakeKey(FontStyle style, std::uint32_t size, char32_t codepoint) {
            return (static_cast<std::uint32_t>(style) << 31) | ((size & 0x7Fu) << 24)
                | (static_cast<std::uint32_t>(codepoint) & 0x00FFFFFFu);
        }

    }

    Fonts::Fonts() = default;

    Fonts::~Fonts() = default;

    bool Fonts::Load(
        const std::uint8_t *regular, std::size_t regular_size,
        const std::uint8_t *bold, std::size_t bold_size) {
        for (auto &slot : m_cache) {
            slot.key = EmptyKey;
            slot.glyph = Glyph{};
        }
        m_loaded[0] = regular != nullptr && regular_size > 0 && stbtt_InitFont(&m_info[0], regular, 0) != 0;
        m_loaded[1] = bold != nullptr && bold_size > 0 && stbtt_InitFont(&m_info[1], bold, 0) != 0;
        return Loaded();
    }

    float Fonts::LineHeight(FontStyle style, float size) const {
        const int index = static_cast<int>(style);
        if (!m_loaded[index]) {
            return size;
        }
        const float scale = stbtt_ScaleForPixelHeight(&m_info[index], size);
        int ascent = 0;
        int descent = 0;
        int line_gap = 0;
        stbtt_GetFontVMetrics(&m_info[index], &ascent, &descent, &line_gap);
        return scale * static_cast<float>(ascent - descent + line_gap);
    }

    float Fonts::Ascent(FontStyle style, float size) const {
        const int index = static_cast<int>(style);
        if (!m_loaded[index]) {
            return size;
        }
        const float scale = stbtt_ScaleForPixelHeight(&m_info[index], size);
        int ascent = 0;
        int descent = 0;
        int line_gap = 0;
        stbtt_GetFontVMetrics(&m_info[index], &ascent, &descent, &line_gap);
        return scale * static_cast<float>(ascent);
    }

    const Fonts::Glyph &Fonts::GlyphFor(FontStyle style, float size, char32_t codepoint) const {
        const int index = static_cast<int>(style);
        const std::uint32_t key = MakeKey(style, Quantize(size), codepoint);
        Slot &slot = m_cache[key % CacheEntries];
        if (slot.key == key) {
            return slot.glyph;
        }

        slot.key = EmptyKey;
        slot.glyph = Glyph{};

        int glyph_index = stbtt_FindGlyphIndex(&m_info[index], static_cast<int>(codepoint));
        if (glyph_index == 0) {
            /* Знака в шрифте нет: рисуется вопросительный знак, чтобы текст не терялся молча. */
            glyph_index = stbtt_FindGlyphIndex(&m_info[index], static_cast<int>(U'?'));
        }
        if (glyph_index == 0) {
            return slot.glyph;
        }

        const float scale = stbtt_ScaleForPixelHeight(&m_info[index], size);
        int x0 = 0;
        int y0 = 0;
        int x1 = 0;
        int y1 = 0;
        stbtt_GetGlyphBitmapBoxSubpixel(&m_info[index], glyph_index, scale, scale, 0.0f, 0.0f, &x0, &y0, &x1, &y1);
        const int width  = x1 - x0;
        const int height = y1 - y0;

        Glyph glyph;
        glyph.offset_x = x0;
        glyph.offset_y = y0;
        glyph.width    = width;
        glyph.height   = height;
        int advance = 0;
        int left_side_bearing = 0;
        stbtt_GetGlyphHMetrics(&m_info[index], glyph_index, &advance, &left_side_bearing);
        glyph.advance = scale * static_cast<float>(advance);
        if (width > 0 && height > 0) {
            glyph.bits = std::make_unique<std::uint8_t[]>(static_cast<std::size_t>(width) * static_cast<std::size_t>(height));
            stbtt_MakeGlyphBitmapSubpixel(&m_info[index], glyph.bits.get(), width, height, width, scale, scale, 0.0f, 0.0f, glyph_index);
        }
        glyph.valid = true;

        slot.glyph = std::move(glyph);
        slot.key   = key;
        return slot.glyph;
    }

    float Fonts::Measure(FontStyle style, float size, std::string_view text) const {
        float width = 0.0f;
        std::size_t position = 0;
        while (position < text.size()) {
            const char32_t codepoint = DecodeUtf8(text, position);
            if (codepoint == U'\n') {
                continue;
            }
            width += GlyphFor(style, size, codepoint).advance;
        }
        return width;
    }

    float Fonts::Draw(Canvas &canvas, FontStyle style, float size, float x, float y, Color color, std::string_view text) const {
        const int baseline = static_cast<int>(y + Ascent(style, size) + 0.5f);
        float pen = x;
        std::size_t position = 0;
        while (position < text.size()) {
            const char32_t codepoint = DecodeUtf8(text, position);
            if (codepoint == U'\n') {
                continue;
            }
            const Glyph &glyph = GlyphFor(style, size, codepoint);
            if (glyph.valid && glyph.bits) {
                const int left = static_cast<int>(pen + 0.5f) + glyph.offset_x;
                for (int row = 0; row < glyph.height; row++) {
                    const std::uint8_t *line = glyph.bits.get() + static_cast<std::size_t>(row) * static_cast<std::size_t>(glyph.width);
                    for (int column = 0; column < glyph.width; column++) {
                        if (line[column] != 0) {
                            canvas.Blend(left + column, baseline + glyph.offset_y + row, color, static_cast<float>(line[column]) / 255.0f);
                        }
                    }
                }
            }
            pen += glyph.advance;
        }
        return pen - x;
    }

    template <typename Line>
    int Fonts::LayoutLines(FontStyle style, float size, float width, std::string_view text, Line line) const {
        const float space = GlyphFor(style, size, U' ').advance;
        int count = 0;

        /* Строка хранится как отрезок исходного текста от начала первого слова до конца последнего. */
        std::size_t line_begin = 0;
        std::size_t line_end = 0;
        float pen = 0.0f;
        std::size_t position = 0;

        const auto emit = [&]() {
            line(text.substr(line_begin, line_end - line_begin));
            count++;
        };

        while (true) {
            const std::size_t stop = text.find_first_of(" \n", position);
            const std::size_t word_end = stop == std::string_view::npos ? text.size() : stop;
            const std::string_view word = text.substr(position, word_end - position);
            const float word_width = word.empty() ? 0.0f : Measure(style, size, word);

            if (!word.empty()) {
                if (line_end == line_begin) {
                    line_begin = position;
                    pen        = word_width;
                } else if (pen + space + word_width <= width) {
                    pen += space + word_width;
                } else {
                    emit();
                    line_begin = position;
                    pen        = word_width;
                }
                line_end = word_end;
            }

            if (stop == std::string_view::npos) {
                break;
            }
            if (text[stop] == U'\n') {
                emit();
                position  = stop + 1;
                line_begin = position;
                line_end   = position;
                pen        = 0.0f;
            } else {
                position = word_end + 1;
            }
        }
        emit();
        return count;
    }

    float Fonts::DrawWrapped(
        Canvas &canvas, FontStyle style, float size, float x, float y, float width, float line_gap, Color color,
        std::string_view text) const {
        const float step = LineHeight(style, size) + line_gap;
        int index = 0;
        LayoutLines(style, size, width, text, [&](std::string_view line) {
            Draw(canvas, style, size, x, y + step * static_cast<float>(index), color, line);
            index++;
        });
        return step * static_cast<float>(index) - line_gap;
    }

    float Fonts::MeasureWrapped(FontStyle style, float size, float width, float line_gap, std::string_view text) const {
        const int count = LayoutLines(style, size, width, text, [](std::string_view) {});
        return (LineHeight(style, size) + line_gap) * static_cast<float>(count) - line_gap;
    }

    std::string Fonts::Ellipsize(FontStyle style, float size, std::string_view text, float width) const {
        if (Measure(style, size, text) <= width) {
            return std::string(text);
        }
        const float ellipsis = Measure(style, size, kEllipsis);
        float pen = 0.0f;
        std::size_t position = 0;
        std::size_t cut = 0;
        while (position < text.size()) {
            const char32_t codepoint = DecodeUtf8(text, position);
            const float advance = GlyphFor(style, size, codepoint).advance;
            if (pen + advance > width - ellipsis) {
                break;
            }
            pen += advance;
            cut = position;
        }
        return std::string(text.substr(0, cut)) + kEllipsis;
    }

}
