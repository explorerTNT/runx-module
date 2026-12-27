/* Состояние программы: реализация. */
#include "runx_link_app.hpp"
#include "runx_link_keyboard.hpp"
#include "ui_theme.hpp"

#include <switch.h>

#include <pthread.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <utility>

namespace runx::link {

    namespace theme = runx::ui::theme;

    using runx::ui::Canvas;
    using runx::ui::Color;
    using runx::ui::Fonts;
    using runx::ui::FontStyle;
    using runx::ui::Icon;
    using runx::ui::RowView;

    namespace {

        constexpr float RowsTopHome     = theme::ContentTop + 64.0f;
        constexpr float DoneLeftWidth   = 660.0f;
        constexpr float DoneRightX      = theme::Margin + DoneLeftWidth + 36.0f;
        constexpr float DoneRightWidth  = static_cast<float>(theme::ScreenWidth) - DoneRightX - theme::Margin;
        constexpr float DonePanelHeight = theme::FooterCenter - 50.0f - theme::ContentTop;

        const KeyboardText NicknameText{"Ник RunX", "От 3 до 16 латинских букв, цифр или знака подчёркивания", "Например, LinkPlayer"};
        const KeyboardText PasswordText{"Пароль RunX", "Не меньше 10 символов", "Пароль"};
        const KeyboardText RepeatText{"Пароль ещё раз", "Должен совпасть с предыдущим", "Пароль"};

        /* Строка точек вместо пароля: длина не показывается точно. */
        std::string Masked(const std::string &password) {
            if (password.empty()) {
                return "не задан";
            }
            std::string dots;
            for (size_t index = 0; index < std::min<size_t>(password.size(), 12); index++) {
                dots += "\xe2\x80\xa2";
            }
            return dots;
        }

    }

    App::App() = default;

    void App::Start() {
        LoadServer(m_server);
        m_module   = ReadModuleState();
        m_profiles = ListProfiles();
    }

    int App::RowCount() const {
        switch (m_screen) {
            case Screen::Home:
                return 3;
            case Screen::Form:
                return m_registration ? 4 : 3;
            case Screen::Error:
                return 2;
            case Screen::About:
            case Screen::Progress:
            case Screen::Done:
                break;
        }
        return 0;
    }

    float App::RowsTop() const {
        return m_screen == Screen::Home ? RowsTopHome : theme::ContentTop;
    }

    /* Номер строки под точкой касания или -1. Строки идут с шагом высота плюс промежуток. */
    int App::RowAt(int x, int y) const {
        const float top = RowsTop();
        if (x < theme::Margin || x > theme::Margin + theme::ContentWidth || y < top) {
            return -1;
        }
        const float offset = (static_cast<float>(y) - top) / (theme::RowHeight + theme::RowGap);
        const int index = static_cast<int>(offset);
        if (index < 0 || index >= RowCount()) {
            return -1;
        }
        const float within = (static_cast<float>(y) - top) - static_cast<float>(index) * (theme::RowHeight + theme::RowGap);
        return within <= theme::RowHeight ? index : -1;
    }

    void App::Activate(int index) {
        switch (m_screen) {
            case Screen::Home:
                if (index == 0 || index == 1) {
                    m_registration = index == 1;
                    m_screen       = Screen::Form;
                    m_focus        = 0;
                } else if (index == 2) {
                    m_screen = Screen::About;
                }
                break;
            case Screen::Form:
                if (index == 0) {
                    AskText(NicknameText, m_nickname, 16, false);
                } else if (index == 1) {
                    AskText(PasswordText, m_password, 256, true);
                } else if (m_registration && index == 2) {
                    AskText(RepeatText, m_repeat, 256, true);
                } else {
                    BeginRequest();
                }
                break;
            case Screen::Error:
                if (index == 0) {
                    BeginRequest();
                } else {
                    m_screen = Screen::Form;
                    m_focus  = 0;
                }
                break;
            case Screen::About:
            case Screen::Progress:
            case Screen::Done:
                break;
        }
    }

    void App::Handle(std::uint64_t down, bool touched, int touch_x, int touch_y) {
        if (down == 0 && !touched) {
            return;
        }

        if (m_screen == Screen::Done && (down & (HidNpadButton_A | HidNpadButton_B | HidNpadButton_Plus)) != 0) {
            m_finished = true;
            return;
        }

        if (touched) {
            const int index = RowAt(touch_x, touch_y);
            if (index >= 0) {
                m_focus = index;
                Activate(index);
            }
            return;
        }

        const int count = RowCount();
        if (count > 0) {
            if ((down & HidNpadButton_Down) != 0) {
                m_focus = (m_focus + 1) % count;
            }
            if ((down & HidNpadButton_Up) != 0) {
                m_focus = (m_focus + count - 1) % count;
            }
        }

        if ((down & HidNpadButton_A) != 0) {
            if (m_screen == Screen::About) {
                m_screen = Screen::Home;
            } else if (m_screen != Screen::Progress && m_screen != Screen::Done && count > 0) {
                Activate(m_focus);
            }
        }

        if ((down & HidNpadButton_B) != 0) {
            if (m_screen == Screen::Home) {
                m_finished = true;
            } else if (m_screen == Screen::Form || m_screen == Screen::Error || m_screen == Screen::About) {
                m_screen = Screen::Home;
                m_focus  = 0;
            }
        }

        if ((down & HidNpadButton_Plus) != 0 && m_screen != Screen::Progress) {
            m_finished = true;
        }
    }

    void App::BeginRequest() {
        if (m_request_state.load() != 0) {
            return;
        }
        /* Неполная форма не отправляется: выделение переходит на первое пустое поле. */
        if (m_nickname.empty()) {
            m_focus = 0;
            return;
        }
        if (m_password.empty()) {
            m_focus = 1;
            return;
        }
        if (m_registration && m_repeat.empty()) {
            m_focus = 2;
            return;
        }

        {
            std::scoped_lock lock(m_request_mutex);
            m_pending.intent          = m_registration ? Intent::Register : Intent::Login;
            m_pending.nickname        = m_nickname;
            m_pending.password        = m_password;
            m_pending.password_repeat = m_registration ? m_repeat : std::string();
            m_request_result          = RequestResult{};
        }

        m_request_state.store(1);
        pthread_t thread{};
        pthread_attr_t attributes;
        pthread_attr_init(&attributes);
        pthread_attr_setstacksize(&attributes, 0x20000);
        const int created = pthread_create(&thread, &attributes, RequestMain, this);
        pthread_attr_destroy(&attributes);
        if (created != 0) {
            m_request_state.store(0);
            m_failure = "Не удалось запустить запрос к серверу.";
            m_focus   = 0;
            m_screen  = Screen::Error;
            return;
        }
        pthread_detach(thread);

        m_phase  = 0.0f;
        m_screen = Screen::Progress;
    }

    void *App::RequestMain(void *argument) {
        App &app = *static_cast<App *>(argument);

        Pending pending;
        Server server;
        {
            std::scoped_lock lock(app.m_request_mutex);
            pending = app.m_pending;
            server  = app.m_server;
        }

        RequestResult result;
        std::string body;
        if (!BuildRequest(pending.intent, pending.nickname, pending.password, pending.password_repeat, body)) {
            result.failure = "Ник или пароль длиннее предела.";
        } else {
            std::string response;
            std::string failure;
            if (!HttpsPost(server, LinkPath, body.c_str(), response, failure)) {
                result.failure = failure;
            } else {
                int status = 0;
                std::string payload;
                Outcome outcome;
                if (ParseHttpResponse(response, status, payload)) {
                    outcome = Interpret(status, payload);
                } else {
                    outcome.failure = "Ответ сервера RunX не разобран.";
                }
                if (!outcome.ok) {
                    result.failure = outcome.failure;
                } else if (!WriteCode(outcome.reply.code, failure)) {
                    result.failure = failure;
                } else {
                    result.ok    = true;
                    result.reply = outcome.reply;
                    /* Главный признак того, что модуль включён, не журнал, а то, что он принял код:
                       журнал мог не прочитаться, пока модуль его дописывал. Ждём записи об обновлении
                       кода; известная старая сборка код при работе не перечитывает, для неё ждать нечего. */
                    const bool knownOld = app.m_module.found && !app.m_module.Refreshes();
                    result.picked_up = !knownOld && WaitForCodePickup(4000);
                }
            }
        }

        {
            std::scoped_lock lock(app.m_request_mutex);
            if (result.picked_up) {
                app.m_module.found   = true;
                app.m_module.enabled = true;
            }
            app.m_request_result = std::move(result);
        }
        app.m_request_state.store(2);
        return nullptr;
    }

    void App::AcceptResult() {
        RequestResult result;
        {
            std::scoped_lock lock(m_request_mutex);
            result = std::move(m_request_result);
        }
        m_request_state.store(0);

        if (result.ok) {
            m_reply     = result.reply;
            m_picked_up = result.picked_up;
            m_screen    = Screen::Done;
        } else {
            m_failure = result.failure.empty() ? "Запрос не удался." : result.failure;
            m_focus   = 0;
            m_screen  = Screen::Error;
        }
    }

    void App::Advance(float delta_seconds) {
        if (m_screen != Screen::Progress) {
            return;
        }
        m_phase += delta_seconds * 0.8f;
        if (m_phase >= 1.0f) {
            m_phase -= 1.0f;
        }
        if (m_request_state.load() == 2) {
            AcceptResult();
        }
    }

    void App::DrawHome(Canvas &canvas, const Fonts &fonts, const Hud &hud) {
        DrawTitle(canvas, fonts, "RunX Link", m_server.name);

        std::string status = "Модуль RunX не найден";
        Color color        = theme::Danger;
        if (m_module.found) {
            if (m_module.enabled) {
                color  = m_module.Refreshes() ? theme::Success : theme::Warning;
                status = m_module.Refreshes() ? "Модуль RunX включён, код передаётся сразу"
                                              : "Модуль RunX включён, старая сборка: код читается при загрузке";
            } else {
                color  = theme::Warning;
                status = "Модуль RunX выключен в этой загрузке";
            }
            if (m_module.enabled && !m_module.version.empty()) {
                status += ", сборка " + m_module.version;
            }
        }
        DrawStatus(canvas, fonts, theme::Margin, theme::ContentTop, status, color);

        const std::string nickname = m_nickname.empty() ? "ник и пароль" : m_nickname;
        const RowView rows[] = {
            {"Войти в аккаунт RunX", nickname, Icon::User, m_focus == 0, true},
            {"Создать аккаунт", "новый ник и пароль", Icon::Plus, m_focus == 1, true},
            {"Что это?", "", Icon::Info, m_focus == 2, true},
        };
        DrawRows(canvas, fonts, RowsTopHome, rows, 3);
        DrawFooter(canvas, fonts, {{"A", "Выбрать"}, {"B", "Выход"}});
    }

    void App::DrawForm(Canvas &canvas, const Fonts &fonts, const Hud &hud) {
        DrawTitle(canvas, fonts, m_registration ? "Новый аккаунт" : "Вход");

        const std::string nickname = m_nickname.empty() ? "не задан" : m_nickname;
        const std::string password = Masked(m_password);
        const std::string repeated = Masked(m_repeat);
        const std::string action   = m_registration ? "Создать аккаунт" : "Продолжить";
        const int action_index     = m_registration ? 3 : 2;

        std::vector<RowView> rows;
        rows.push_back({"Ник", nickname, Icon::User, m_focus == 0, false});
        rows.push_back({"Пароль", password, Icon::Key, m_focus == 1, false});
        if (m_registration) {
            rows.push_back({"Повторите пароль", repeated, Icon::Key, m_focus == 2, false});
        }
        rows.push_back({action, "проверить на сервере RunX", Icon::Check, m_focus == action_index, false});
        DrawRows(canvas, fonts, theme::ContentTop, rows.data(), static_cast<int>(rows.size()));
        DrawFooter(canvas, fonts, {{"A", "Ввести"}, {"B", "Назад"}});
    }

    void App::DrawAbout(Canvas &canvas, const Fonts &fonts, const Hud &hud) {
        DrawTitle(canvas, fonts, "Что это?");

        float y = theme::ContentTop;
        y += DrawNotice(canvas, fonts, theme::Margin, y, theme::ContentWidth, "Привязка аккаунта RunX к консоли",
                        "Вы входите или регистрируетесь, сервер RunX выдаёт код привязки, программа передаёт его модулю RunX, "
                        "а консоль создаёт профиль так же, как при обычном входе.", theme::Accent) + 24.0f;
        y += DrawNotice(canvas, fonts, theme::Margin, y, theme::ContentWidth, "Пароль защищён",
                        "Пароль уходит только на сервер RunX по защищённому соединению, сертификат проверяется. "
                        "На консоли он нигде не сохраняется.", theme::Success) + 24.0f;
        DrawNotice(canvas, fonts, theme::Margin, y, theme::ContentWidth, "Профиль с сохранениями",
                   "Существующий профиль тоже можно выбрать в настройках. Если консоль не даст его привязать, создайте нового пользователя, "
                   "а сохранения перенесите программой Checkpoint.", theme::Warning);
        DrawFooter(canvas, fonts, {{"A", "Назад"}, {"B", "Назад"}});
    }

    void App::DrawDone(Canvas &canvas, const Fonts &fonts, const Hud &hud) {
        DrawTitle(canvas, fonts, "Готово", m_reply.nickname);

        Color accent          = theme::Success;
        std::string title     = "Код привязки записан";
        std::string body;
        if (!m_module.found) {
            accent = theme::Warning;
            title  = "Модуль RunX не найден";
            body   = "Без модуля консоль не привяжет аккаунт. Установите модуль, включите его арендой и перезагрузите консоль. Код на карте действует 24 часа. Если модуль установлен и включён, откройте RunX Link ещё раз: его журнал мог быть занят в момент чтения.";
        } else if (!m_module.enabled) {
            accent = theme::Warning;
            title  = "Модуль выключен в этой загрузке";
            body   = "Запишите 1 в atmosphere/config/runx-module/enable.txt и перезагрузите консоль. Код сохранён на карте и действует 24 часа.";
        } else if (!m_module.Refreshes()) {
            accent = theme::Warning;
            title  = "Код записан, сборка модуля старая";
            body   = "Эта сборка модуля читает код только при загрузке. Перезагрузите консоль с включённой арендой.";
        } else {
            body = m_picked_up ? "Модуль уже принял код." : "Модуль примет код через несколько секунд.";
        }

        float y = theme::ContentTop;
        y += DrawNotice(canvas, fonts, theme::Margin, y, DoneLeftWidth, title, body, accent) + 28.0f;
        y += DrawStep(canvas, fonts, theme::Margin, y, DoneLeftWidth, 1, "Закройте программу.", false);
        y += DrawStep(canvas, fonts, theme::Margin, y, DoneLeftWidth, 2, "Настройки, Пользователи, выберите профиль.", false);
        DrawStep(canvas, fonts, theme::Margin, y, DoneLeftWidth, 3, "Нажмите «Вход и привязка» и дождитесь окончания.", false);

        /* Справа: профили консоли, чтобы было видно, какой профиль выбирать в настройках. */
        canvas.FillRoundRect(DoneRightX, theme::ContentTop, DoneRightWidth, DonePanelHeight, 24.0f, theme::Panel);
        const float text_x     = DoneRightX + 32.0f;
        const float text_width = DoneRightWidth - 64.0f;
        const std::string hint = "Существующий профиль можно выбрать тоже: если консоль не даст его привязать, создайте нового пользователя.";

        /* Подсказка прижата к низу панели, список профилей занимает место между заголовком и подсказкой. */
        const float hint_top = theme::ContentTop + DonePanelHeight - 28.0f - fonts.MeasureWrapped(FontStyle::Regular, theme::CaptionSize, text_width, 6.0f, hint);
        float panel_y = theme::ContentTop + 28.0f;
        fonts.Draw(canvas, FontStyle::Bold, theme::RowDetailSize, text_x, panel_y, theme::Text, "Профили консоли");
        panel_y += fonts.LineHeight(FontStyle::Bold, theme::RowDetailSize) + 18.0f;
        if (m_profiles.empty()) {
            panel_y += fonts.DrawWrapped(canvas, FontStyle::Regular, theme::BodySize, text_x, panel_y, text_width, 8.0f, theme::TextSecondary,
                                         "Профили не найдены. Создайте пользователя в настройках консоли.");
        } else {
            const float line_height = fonts.LineHeight(FontStyle::Regular, theme::BodySize);
            const float line_step   = line_height + 14.0f;
            const size_t capacity   = static_cast<size_t>((hint_top - 16.0f - panel_y) / line_step);
            for (size_t index = 0; index < m_profiles.size() && index < capacity; index++) {
                canvas.FillCircle(text_x + 7.0f, panel_y + line_height * 0.55f, 6.0f, theme::Accent);
                fonts.Draw(canvas, FontStyle::Regular, theme::BodySize, text_x + 28.0f, panel_y, theme::Text, m_profiles[index].nickname);
                panel_y += line_step;
            }
        }
        fonts.DrawWrapped(canvas, FontStyle::Regular, theme::CaptionSize, text_x, hint_top, text_width, 6.0f, theme::TextMuted, hint);

        DrawFooter(canvas, fonts, {{"A", "Готово"}});
    }

    void App::DrawError(Canvas &canvas, const Fonts &fonts, const Hud &hud) {
        DrawTitle(canvas, fonts, m_registration ? "Новый аккаунт" : "Вход");

        float y = theme::ContentTop;
        y += DrawNotice(canvas, fonts, theme::Margin, y, theme::ContentWidth, "Не получилось", m_failure, theme::Danger) + 24.0f;
        const RowView rows[] = {
            {"Попробовать снова", "", Icon::Check, m_focus == 0, false},
            {"Изменить данные", "вернуться к форме", Icon::None, m_focus == 1, false},
        };
        DrawRows(canvas, fonts, y, rows, 2);
        DrawFooter(canvas, fonts, {{"A", "Выбрать"}, {"B", "Назад"}});
    }

    void App::Render(Canvas &canvas, const Fonts &fonts, const Hud &hud) {
        if (m_screen == Screen::Progress) {
            DrawProgress(canvas, fonts, m_registration ? "Новый аккаунт" : "Вход",
                         m_registration ? "Создаём аккаунт и получаем код привязки" : "Проверяем ник и пароль",
                         "Защищённое соединение с сервером RunX, сертификат проверен.", m_phase);
            DrawTopBar(canvas, fonts, hud.clock, hud.power);
            return;
        }

        DrawBackground(canvas);
        DrawTopBar(canvas, fonts, hud.clock, hud.power);
        switch (m_screen) {
            case Screen::Home:
                DrawHome(canvas, fonts, hud);
                break;
            case Screen::Form:
                DrawForm(canvas, fonts, hud);
                break;
            case Screen::About:
                DrawAbout(canvas, fonts, hud);
                break;
            case Screen::Done:
                DrawDone(canvas, fonts, hud);
                break;
            case Screen::Error:
                DrawError(canvas, fonts, hud);
                break;
            case Screen::Progress:
                break;
        }
    }

}
