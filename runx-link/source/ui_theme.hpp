/* Палитра и размеры интерфейса в стиле тёмной темы системного меню консоли.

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

namespace runx::ui::theme {

    constexpr Color Background    = Rgba(0x1F, 0x1F, 0x23);
    constexpr Color BackgroundGlow = Rgba(0x30, 0x30, 0x38, 70);
    constexpr Color Panel         = Rgba(0x2C, 0x2C, 0x31);
    constexpr Color PanelFocused  = Rgba(0x3C, 0x3C, 0x43);
    constexpr Color PanelSunken   = Rgba(0x23, 0x23, 0x27);

    /* Цвет выделения тёмной темы: бирюзовый. */
    constexpr Color Accent        = Rgba(0x1C, 0xC5, 0xE3);
    constexpr Color OnAccent      = Rgba(0x0A, 0x1A, 0x20);

    constexpr Color Text          = Rgba(0xF4, 0xF4, 0xF5);
    constexpr Color TextSecondary = Rgba(0xAB, 0xAB, 0xB3);
    constexpr Color TextMuted     = Rgba(0x76, 0x76, 0x7E);
    constexpr Color Danger        = Rgba(0xE2, 0x5F, 0x5F);
    constexpr Color Success       = Rgba(0x4C, 0xD1, 0x6B);
    constexpr Color Warning       = Rgba(0xE8, 0xB0, 0x4B);

    constexpr Color ButtonFace    = Rgba(0xDD, 0xDD, 0xE0);
    constexpr Color ButtonInk     = Rgba(0x1C, 0x1C, 0x20);

    constexpr int ScreenWidth  = 1280;
    constexpr int ScreenHeight = 720;

    constexpr float Margin        = 64.0f;
    constexpr float ContentWidth  = 1152.0f;

    constexpr float TopBarHeight  = 56.0f;
    constexpr float TitleTop      = 74.0f;
    constexpr float TitleSize     = 38.0f;
    constexpr float TitleRuleTop  = 128.0f;
    constexpr float TitleRuleWidth  = 128.0f;
    constexpr float TitleRuleHeight = 4.0f;
    constexpr float ContentTop    = 166.0f;

    constexpr float RowHeight     = 84.0f;
    constexpr float RowGap        = 16.0f;
    constexpr float RowRadius     = 18.0f;
    constexpr float IconSize      = 56.0f;
    constexpr float IconInset     = 14.0f;
    constexpr float IconRadius    = 14.0f;
    constexpr float RowPad        = 28.0f;
    constexpr float FocusThickness = 4.0f;

    constexpr float RowTextSize   = 26.0f;
    constexpr float RowDetailSize = 22.0f;
    constexpr float BodySize      = 24.0f;
    constexpr float HintSize      = 20.0f;
    constexpr float CaptionSize   = 18.0f;
    constexpr float SmallSize     = 17.0f;

    constexpr float FooterCenter  = 664.0f;
    constexpr float HintButtonRadius = 15.0f;
    constexpr float HintGap       = 14.0f;
    constexpr float HintGroupGap  = 48.0f;

}
