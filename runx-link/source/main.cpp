/* RunX Link: домашняя программа, которая привязывает аккаунт RunX к профилю консоли.
   Пользователь входит или регистрируется системной клавиатурой, программа отправляет ник и пароль
   на сервер RunX по HTTPS с полной проверкой сертификата, записывает полученный код привязки
   в файл модуля RunX и объясняет, какие кнопки нажать в настройках консоли.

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
#include "runx_link_app.hpp"
#include "ui_theme.hpp"

#include <switch.h>

#include <ctime>
#include <memory>
#include <string>
#include <vector>

namespace {

    std::vector<std::uint8_t> ReadFile(const char *path) {
        std::vector<std::uint8_t> data;
        FILE *file = std::fopen(path, "rb");
        if (file == nullptr) {
            return data;
        }
        std::uint8_t buffer[16384];
        while (true) {
            const size_t part = std::fread(buffer, 1, sizeof(buffer), file);
            if (part == 0) {
                break;
            }
            data.insert(data.end(), buffer, buffer + part);
        }
        std::fclose(file);
        return data;
    }

    /* Местное время консоли в виде ЧЧ:ММ. При отказе службы времени берётся системный вызов. */
    std::string ReadClock() {
        std::time_t now = std::time(nullptr);
        u64 current = 0;
        if (R_SUCCEEDED(timeGetCurrentTime(TimeType_LocalSystemClock, &current))) {
            now = static_cast<std::time_t>(current);
        }
        std::tm local{};
        localtime_r(&now, &local);
        char text[8];
        std::snprintf(text, sizeof(text), "%02d:%02d", local.tm_hour, local.tm_min);
        return text;
    }

    runx::ui::PowerView ReadPower() {
        runx::ui::PowerView power;
        u32 percentage = 0;
        if (R_SUCCEEDED(psmGetBatteryChargePercentage(&percentage))) {
            power.battery_percent = static_cast<int>(percentage);
        }
        return power;
    }

}

int main() {
    const Result romfs = romfsInit();
    const auto regular = ReadFile("romfs:/font/NotoSans-Regular.ttf");
    const auto bold    = ReadFile("romfs:/font/NotoSans-Bold.ttf");

    /* Кэш глифов и состояние программы велики для стека главного потока: они живут в куче. */
    const auto fonts = std::make_unique<runx::ui::Fonts>();
    const bool fonts_ok = fonts->Load(regular.data(), regular.size(), bold.data(), bold.size());
    const auto app = std::make_unique<runx::link::App>();

    fsdevMountSdmc();
    const Result sockets = socketInitializeDefault();
    const Result ssl     = R_SUCCEEDED(sockets) ? sslInitialize(2) : sockets;
    const Result time    = timeInitialize();
    const Result power   = psmInitialize();

    hidInitializeTouchScreen();
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad{};
    padInitializeDefault(&pad);

    Framebuffer framebuffer{};
    framebufferCreate(&framebuffer, nwindowGetDefault(), static_cast<u32>(runx::ui::theme::ScreenWidth),
                      static_cast<u32>(runx::ui::theme::ScreenHeight), PIXEL_FORMAT_RGBA_8888, 2);
    framebufferMakeLinear(&framebuffer);

    if (fonts_ok) {
        app->Start();
    }

    while (appletMainLoop() && !app->Finished()) {
        padUpdate(&pad);
        const u64 down = padGetButtonsDown(&pad);

        /* Касание считается нажатием один раз, при новом образце: удержание пальца не повторяет действие. */
        static u64 previous_touch_sample = 0;
        HidTouchScreenState touch{};
        bool touched = false;
        int touch_x = 0;
        int touch_y = 0;
        if (hidGetTouchScreenStates(&touch, 1) > 0 && touch.count > 0 && touch.sampling_number != previous_touch_sample) {
            previous_touch_sample = touch.sampling_number;
            touched = true;
            touch_x = static_cast<int>(touch.touches[0].x);
            touch_y = static_cast<int>(touch.touches[0].y);
        }

        app->Handle(down, touched, touch_x, touch_y);
        app->Advance(1.0f / 60.0f);

        u32 stride = 0;
        auto *pixels = static_cast<std::uint32_t *>(framebufferBegin(&framebuffer, &stride));
        runx::ui::Canvas canvas(pixels, runx::ui::theme::ScreenWidth, runx::ui::theme::ScreenHeight,
                                static_cast<int>(stride / sizeof(std::uint32_t)));
        runx::link::Hud hud;
        hud.clock = ReadClock();
        hud.power = ReadPower();
        if (fonts_ok) {
            app->Render(canvas, *fonts, hud);
        } else {
            runx::ui::DrawBackground(canvas);
        }
        framebufferEnd(&framebuffer);
    }

    framebufferClose(&framebuffer);
    if (R_SUCCEEDED(power)) {
        psmExit();
    }
    if (R_SUCCEEDED(time)) {
        timeExit();
    }
    if (R_SUCCEEDED(sockets) && R_SUCCEEDED(ssl)) {
        sslExit();
    }
    if (R_SUCCEEDED(sockets)) {
        socketExit();
    }
    if (R_SUCCEEDED(romfs)) {
        romfsExit();
    }
    return 0;
}
