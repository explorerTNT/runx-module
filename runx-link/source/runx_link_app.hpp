/* Состояние программы: экраны, ввод и запрос к серверу.
   Программа работает так: пользователь входит или регистрируется, запрос уходит на сервер RunX
   из фоновой нити, полученный код привязки записывается в файл модуля, и пользователю объясняют,
   какие кнопки нажать в настройках консоли, чтобы профиль создался.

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
#include "runx_link_api.hpp"
#include "runx_link_net.hpp"
#include "runx_link_profiles.hpp"
#include "runx_link_store.hpp"
#include "ui_font.hpp"
#include "ui_views.hpp"

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace runx::link {

    /* Сведения для верхней строки: часы и батарея. */
    struct Hud {
        std::string clock;
        ui::PowerView power;
    };

    enum class Screen : std::uint8_t {
        Home,
        Form,
        About,
        Progress,
        Done,
        Error,
    };

    class App {
        public:
            App();

            /* Читает сервер, состояние модуля и профили. Вызывается до первого кадра. */
            void Start();

            /* Обрабатывает нажатия. down это маска кнопок libnx, нажатых в этом кадре.
               Касание задаётся координатами в пикселях экрана и действует при touched. */
            void Handle(std::uint64_t down, bool touched, int touch_x, int touch_y);

            /* Продвигает время: анимация ожидания и приём результата фоновой нити. */
            void Advance(float delta_seconds);

            /* Рисует текущий экран. */
            void Render(ui::Canvas &canvas, const ui::Fonts &fonts, const Hud &hud);

            /* true, когда программа должна завершиться. */
            bool Finished() const { return m_finished; }

        private:
            struct Pending {
                Intent      intent = Intent::Login;
                std::string nickname;
                std::string password;
                std::string password_repeat;
            };

            struct RequestResult {
                bool        ok        = false;
                std::string failure;
                Reply       reply;
                bool        picked_up = false;
            };

            void Activate(int index);
            void BeginRequest();
            void AcceptResult();
            int  RowAt(int x, int y) const;
            int  RowCount() const;
            float RowsTop() const;
            void DrawHome(ui::Canvas &canvas, const ui::Fonts &fonts, const Hud &hud);
            void DrawForm(ui::Canvas &canvas, const ui::Fonts &fonts, const Hud &hud);
            void DrawAbout(ui::Canvas &canvas, const ui::Fonts &fonts, const Hud &hud);
            void DrawDone(ui::Canvas &canvas, const ui::Fonts &fonts, const Hud &hud);
            void DrawError(ui::Canvas &canvas, const ui::Fonts &fonts, const Hud &hud);

            static void *RequestMain(void *argument);

            Server              m_server{};
            ModuleState         m_module;
            std::vector<Profile> m_profiles;

            Screen m_screen       = Screen::Home;
            int    m_focus        = 0;
            bool   m_registration = false;
            std::string m_nickname;
            std::string m_password;
            std::string m_repeat;

            Pending             m_pending;
            std::atomic<int>    m_request_state{0};   /* 0 покой, 1 запрос идёт, 2 результат готов */
            std::mutex          m_request_mutex;
            RequestResult       m_request_result;

            Reply        m_reply;
            std::string  m_failure;
            bool         m_picked_up = false;
            float        m_phase     = 0.0f;
            bool         m_finished  = false;
    };

}
