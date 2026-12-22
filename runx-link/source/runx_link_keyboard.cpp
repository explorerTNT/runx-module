/* Системная клавиатура консоли: реализация. */
#include "runx_link_keyboard.hpp"

#include <switch.h>

namespace runx::link {

    bool AskText(const KeyboardText &text, std::string &value, size_t max_length, bool password) {
        SwkbdConfig keyboard{};
        if (R_FAILED(swkbdCreate(&keyboard, 0))) {
            return false;
        }

        bool confirmed = false;
        char buffer[1024]{};
        if (password) {
            swkbdConfigMakePresetPassword(&keyboard);
        } else {
            swkbdConfigMakePresetUserName(&keyboard);
        }
        swkbdConfigSetHeaderText(&keyboard, text.header);
        swkbdConfigSetSubText(&keyboard, text.sub);
        swkbdConfigSetGuideText(&keyboard, text.guide);
        swkbdConfigSetOkButtonText(&keyboard, "Готово");
        swkbdConfigSetDicFlag(&keyboard, false);
        swkbdConfigSetStringLenMax(&keyboard, static_cast<u32>(max_length));
        if (!value.empty()) {
            std::snprintf(buffer, sizeof(buffer), "%s", value.c_str());
        }
        swkbdConfigSetInitialText(&keyboard, value.empty() ? "" : buffer);

        if (R_SUCCEEDED(swkbdShow(&keyboard, buffer, sizeof(buffer)))) {
            value = buffer;
            confirmed = !value.empty();
        }

        swkbdClose(&keyboard);
        return confirmed;
    }

}
