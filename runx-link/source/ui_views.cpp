/* Экраны: реализация. */
#include "ui_views.hpp"
#include "ui_theme.hpp"
#include <string>

namespace runx::ui {

    namespace {

        /* Верх текста, при котором строка стоит по центру коробки. */
        float CenteredTop(const Fonts &fonts, FontStyle style, float size, float box_top, float box_height) {
            return box_top + (box_height - fonts.LineHeight(style, size)) * 0.5f;
        }

        /* Значок внутри квадратика строки. Цвет задаётся вызывающим. */
        void DrawIcon(Canvas &canvas, Icon icon, float cx, float cy, Color color) {
            switch (icon) {
                case Icon::User:
                    canvas.FillCircle(cx, cy - 8.0f, 9.0f, color);
                    canvas.FillRoundRect(cx - 15.0f, cy + 4.0f, 30.0f, 14.0f, 7.0f, color);
                    break;
                case Icon::Profile:
                    canvas.StrokeRoundRect(cx - 17.0f, cy - 17.0f, 34.0f, 34.0f, 9.0f, 4.0f, color);
                    canvas.FillCircle(cx, cy - 6.0f, 6.0f, color);
                    canvas.FillRoundRect(cx - 10.0f, cy + 2.0f, 20.0f, 10.0f, 5.0f, color);
                    break;
                case Icon::Plus:
                    canvas.FillRoundRect(cx - 14.0f, cy - 3.5f, 28.0f, 7.0f, 3.5f, color);
                    canvas.FillRoundRect(cx - 3.5f, cy - 14.0f, 7.0f, 28.0f, 3.5f, color);
                    break;
                case Icon::Info:
                    canvas.StrokeCircle(cx, cy, 17.0f, 4.0f, color);
                    canvas.FillCircle(cx, cy - 8.0f, 3.2f, color);
                    canvas.FillRoundRect(cx - 2.6f, cy - 2.0f, 5.2f, 11.0f, 2.6f, color);
                    break;
                case Icon::Key:
                    canvas.StrokeCircle(cx - 8.0f, cy, 7.5f, 5.0f, color);
                    canvas.FillRoundRect(cx - 3.0f, cy - 2.5f, 20.0f, 5.0f, 2.5f, color);
                    canvas.FillRoundRect(cx + 10.0f, cy, 5.0f, 8.0f, 2.5f, color);
                    break;
                case Icon::Check:
                    canvas.StrokeLine(cx - 14.0f, cy + 1.0f, cx - 5.0f, cy + 10.0f, 6.0f, color);
                    canvas.StrokeLine(cx - 5.0f, cy + 10.0f, cx + 15.0f, cy - 11.0f, 6.0f, color);
                    break;
                case Icon::Warning:
                    canvas.StrokeLine(cx, cy - 14.0f, cx - 16.0f, cy + 12.0f, 5.0f, color);
                    canvas.StrokeLine(cx - 16.0f, cy + 12.0f, cx + 16.0f, cy + 12.0f, 5.0f, color);
                    canvas.StrokeLine(cx + 16.0f, cy + 12.0f, cx, cy - 14.0f, 5.0f, color);
                    canvas.FillRoundRect(cx - 2.5f, cy - 5.0f, 5.0f, 10.0f, 2.5f, color);
                    canvas.FillCircle(cx, cy + 8.0f, 2.5f, color);
                    break;
                case Icon::None:
                    break;
            }
        }

    }

    void DrawBackground(Canvas &canvas) {
        canvas.Clear(theme::Background);
        canvas.FillGlow(static_cast<float>(theme::ScreenWidth) - 140.0f, -60.0f, 560.0f, theme::BackgroundGlow);
        canvas.FillGlow(120.0f, static_cast<float>(theme::ScreenHeight) + 80.0f, 500.0f, theme::BackgroundGlow);
    }

    void DrawTopBar(Canvas &canvas, const Fonts &fonts, std::string_view clock, const PowerView &power) {
        float right = static_cast<float>(theme::ScreenWidth) - theme::Margin;

        /* Батарея: контур, выступ справа и заливка по заряду. */
        constexpr float battery_width = 30.0f;
        constexpr float battery_height = 15.0f;
        const float battery_top = (theme::TopBarHeight - battery_height) * 0.5f;
        canvas.StrokeRoundRect(right - battery_width - 3.0f, battery_top, battery_width, battery_height, 4.0f, 2.0f, theme::TextSecondary);
        canvas.FillRoundRect(right - 3.0f, battery_top + 4.0f, 3.0f, battery_height - 8.0f, 1.5f, theme::TextSecondary);
        if (power.battery_percent >= 0) {
            const Color fill = power.battery_percent <= 15 ? theme::Danger : power.charging ? theme::Accent : theme::Text;
            const float inner = (battery_width - 8.0f) * std::clamp(static_cast<float>(power.battery_percent) / 100.0f, 0.0f, 1.0f);
            if (inner > 0.5f) {
                canvas.FillRoundRect(right - battery_width - 1.0f, battery_top + 4.0f, inner, battery_height - 8.0f, 2.0f, fill);
            }
        }
        right -= battery_width + 22.0f;

        const float clock_width = fonts.Measure(FontStyle::Regular, theme::HintSize, clock);
        fonts.Draw(canvas, FontStyle::Regular, theme::HintSize, right - clock_width,
                   CenteredTop(fonts, FontStyle::Regular, theme::HintSize, 0.0f, theme::TopBarHeight), theme::Text, clock);
    }

    void DrawTitle(Canvas &canvas, const Fonts &fonts, std::string_view title, std::string_view note) {
        fonts.Draw(canvas, FontStyle::Bold, theme::TitleSize, theme::Margin, theme::TitleTop, theme::Text, title);
        canvas.FillRoundRect(theme::Margin, theme::TitleRuleTop, theme::TitleRuleWidth, theme::TitleRuleHeight, 2.0f, theme::Accent);
        if (!note.empty()) {
            const float width = fonts.Measure(FontStyle::Regular, theme::HintSize, note);
            const float title_height = fonts.LineHeight(FontStyle::Bold, theme::TitleSize);
            fonts.Draw(canvas, FontStyle::Regular, theme::HintSize, static_cast<float>(theme::ScreenWidth) - theme::Margin - width,
                       theme::TitleTop + (title_height - fonts.LineHeight(FontStyle::Regular, theme::HintSize)) * 0.5f + 4.0f,
                       theme::TextSecondary, note);
        }
    }

    float DrawRows(Canvas &canvas, const Fonts &fonts, float top, const RowView *rows, int count) {
        const float x = theme::Margin;
        float y = top;
        for (int index = 0; index < count; index++) {
            const RowView &row = rows[index];

            canvas.FillRoundRect(x, y, theme::ContentWidth, theme::RowHeight, theme::RowRadius,
                                 row.focused ? theme::PanelFocused : theme::Panel);
            if (row.focused) {
                canvas.StrokeRoundRect(x + 2.0f, y + 2.0f, theme::ContentWidth - 4.0f, theme::RowHeight - 4.0f,
                                       theme::RowRadius - 2.0f, theme::FocusThickness, theme::Accent);
            }

            float text_x = x + theme::RowPad;
            if (row.icon != Icon::None) {
                const Color fill = row.danger ? theme::Danger : row.subdued ? theme::TextMuted : theme::Accent;
                canvas.FillRoundRect(x + theme::IconInset, y + theme::IconInset, theme::IconSize, theme::IconSize, theme::IconRadius, fill);
                DrawIcon(canvas, row.icon, x + theme::IconInset + theme::IconSize * 0.5f, y + theme::IconInset + theme::IconSize * 0.5f, theme::OnAccent);
                text_x = x + theme::IconInset + theme::IconSize + 22.0f;
            }

            const FontStyle label_style = row.focused ? FontStyle::Bold : FontStyle::Regular;
            const float reserved_right = theme::RowPad + (row.chevron ? 40.0f : 0.0f);
            float label_width = theme::ContentWidth - (text_x - x) - reserved_right;

            if (!row.detail.empty()) {
                const std::string detail = fonts.Ellipsize(FontStyle::Regular, theme::RowDetailSize, row.detail, 420.0f);
                const float detail_width = fonts.Measure(FontStyle::Regular, theme::RowDetailSize, detail);
                const float detail_x = x + theme::ContentWidth - reserved_right - detail_width;
                fonts.Draw(canvas, FontStyle::Regular, theme::RowDetailSize, detail_x,
                           CenteredTop(fonts, FontStyle::Regular, theme::RowDetailSize, y, theme::RowHeight),
                           row.focused ? theme::Text : theme::TextSecondary, detail);
                label_width = std::min(label_width, detail_x - 24.0f - text_x);
            }

            const std::string label = fonts.Ellipsize(label_style, theme::RowTextSize, row.label, std::max(label_width, 60.0f));
            fonts.Draw(canvas, label_style, theme::RowTextSize, text_x,
                       CenteredTop(fonts, label_style, theme::RowTextSize, y, theme::RowHeight),
                       row.subdued ? theme::TextMuted : theme::Text, label);

            if (row.chevron) {
                const float chevron_x = x + theme::ContentWidth - theme::RowPad + 4.0f;
                const float chevron_y = y + theme::RowHeight * 0.5f;
                const Color color = row.focused ? theme::Text : theme::TextSecondary;
                canvas.StrokeLine(chevron_x - 7.0f, chevron_y - 10.0f, chevron_x + 3.0f, chevron_y, 4.0f, color);
                canvas.StrokeLine(chevron_x + 3.0f, chevron_y, chevron_x - 7.0f, chevron_y + 10.0f, 4.0f, color);
            }

            y += theme::RowHeight + theme::RowGap;
        }
        return y - theme::RowGap;
    }

    float DrawStatus(Canvas &canvas, const Fonts &fonts, float x, float y, std::string_view text, Color color) {
        const float text_width = fonts.Measure(FontStyle::Regular, theme::CaptionSize, text);
        constexpr float height = 40.0f;
        const float width = 18.0f + 12.0f + 10.0f + text_width + 18.0f;

        canvas.FillRoundRect(x, y, width, height, 20.0f, theme::Panel);
        canvas.FillCircle(x + 24.0f, y + height * 0.5f, 6.0f, color);
        fonts.Draw(canvas, FontStyle::Regular, theme::CaptionSize, x + 40.0f,
                   CenteredTop(fonts, FontStyle::Regular, theme::CaptionSize, y, height), theme::TextSecondary, text);
        return width;
    }

    float DrawParagraph(
        Canvas &canvas, const Fonts &fonts, FontStyle style, float size, float x, float y, float width, float line_gap,
        Color color, std::string_view text) {
        return fonts.DrawWrapped(canvas, style, size, x, y, width, line_gap, color, text);
    }

    float DrawNotice(
        Canvas &canvas, const Fonts &fonts, float x, float y, float width, std::string_view title, std::string_view body,
        Color accent) {
        const float text_x = x + 46.0f;
        const float inner = width - (text_x - x) - 28.0f;
        const float title_height = fonts.LineHeight(FontStyle::Bold, theme::RowTextSize);
        const float body_height = body.empty() ? 0.0f : 12.0f + fonts.MeasureWrapped(FontStyle::Regular, theme::BodySize, inner, 8.0f, body);
        const float height = 28.0f + title_height + body_height + 28.0f;

        canvas.FillRoundRect(x, y, width, height, 20.0f, theme::Panel);
        canvas.FillRoundRect(x + 16.0f, y + 20.0f, 6.0f, height - 40.0f, 3.0f, accent);
        fonts.Draw(canvas, FontStyle::Bold, theme::RowTextSize, text_x, y + 28.0f, theme::Text, title);
        if (!body.empty()) {
            fonts.DrawWrapped(canvas, FontStyle::Regular, theme::BodySize, text_x, y + 28.0f + title_height + 12.0f, inner, 8.0f, theme::TextSecondary, body);
        }
        return height;
    }

    void DrawProgress(
        Canvas &canvas, const Fonts &fonts, std::string_view title, std::string_view heading, std::string_view body, float phase) {
        DrawBackground(canvas);
        DrawTitle(canvas, fonts, title);

        constexpr float panel_width = 860.0f;
        constexpr float panel_height = 190.0f;
        const float x = (static_cast<float>(theme::ScreenWidth) - panel_width) * 0.5f;
        const float y = 256.0f;

        canvas.FillRoundRect(x, y, panel_width, panel_height, 24.0f, theme::Panel);
        canvas.StrokeArc(x + 92.0f, y + panel_height * 0.5f, 30.0f, 6.0f, phase * 360.0f, 270.0f, theme::Accent);

        const float text_x = x + 166.0f;
        const float text_width = panel_width - 166.0f - 40.0f;
        const float heading_height = fonts.LineHeight(FontStyle::Bold, theme::RowTextSize);
        const float body_height = body.empty() ? 0.0f : 10.0f + fonts.MeasureWrapped(FontStyle::Regular, theme::BodySize, text_width, 8.0f, body);
        const float block_top = y + (panel_height - heading_height - body_height) * 0.5f;
        fonts.Draw(canvas, FontStyle::Bold, theme::RowTextSize, text_x, block_top, theme::Text, heading);
        if (!body.empty()) {
            fonts.DrawWrapped(canvas, FontStyle::Regular, theme::BodySize, text_x, block_top + heading_height + 10.0f, text_width, 8.0f, theme::TextSecondary, body);
        }
    }

    float DrawStep(Canvas &canvas, const Fonts &fonts, float x, float y, float width, int number, std::string_view text, bool done) {
        const float text_width = width - 64.0f;
        const float line_height = fonts.LineHeight(FontStyle::Regular, theme::BodySize);
        const float text_height = fonts.MeasureWrapped(FontStyle::Regular, theme::BodySize, text_width, 6.0f, text);
        const float height = std::max(36.0f, text_height);
        const float center_y = y + line_height * 0.5f;

        if (done) {
            canvas.FillCircle(x + 18.0f, center_y, 18.0f, theme::Success);
            DrawIcon(canvas, Icon::Check, x + 18.0f, center_y, theme::OnAccent);
        } else {
            canvas.FillCircle(x + 18.0f, center_y, 18.0f, theme::PanelSunken);
            canvas.StrokeCircle(x + 18.0f, center_y, 18.0f, 3.0f, theme::Accent);
            const std::string label = std::to_string(number);
            const float label_width = fonts.Measure(FontStyle::Bold, theme::BodySize, label);
            fonts.Draw(canvas, FontStyle::Bold, theme::BodySize, x + 18.0f - label_width * 0.5f,
                       CenteredTop(fonts, FontStyle::Bold, theme::BodySize, center_y - 18.0f, 36.0f), theme::Text, label);
        }

        fonts.DrawWrapped(canvas, FontStyle::Regular, theme::BodySize, x + 64.0f, y, text_width, 6.0f, theme::Text, text);
        return height + 16.0f;
    }

    void DrawFooter(Canvas &canvas, const Fonts &fonts, std::initializer_list<ActionHint> hints) {
        float x = theme::Margin;
        const float center_y = theme::FooterCenter;

        for (const ActionHint &hint : hints) {
            constexpr float radius = theme::HintButtonRadius;
            canvas.FillCircle(x + radius, center_y, radius, theme::ButtonFace);
            const float letter_width = fonts.Measure(FontStyle::Bold, theme::SmallSize, hint.button);
            fonts.Draw(canvas, FontStyle::Bold, theme::SmallSize, x + radius - letter_width * 0.5f,
                       CenteredTop(fonts, FontStyle::Bold, theme::SmallSize, center_y - radius, radius * 2.0f), theme::ButtonInk, hint.button);
            x += radius * 2.0f + theme::HintGap;
            x += fonts.Draw(canvas, FontStyle::Regular, theme::HintSize, x,
                            CenteredTop(fonts, FontStyle::Regular, theme::HintSize, center_y - radius, radius * 2.0f), theme::Text, hint.text);
            x += theme::HintGroupGap;
        }
    }

}
