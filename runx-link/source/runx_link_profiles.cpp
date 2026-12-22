/* Профили консоли: реализация. */
#include "runx_link_profiles.hpp"

#include <cstdio>

namespace runx::link {

    namespace {

        std::string FixedString(const char *text, size_t size) {
            size_t length = 0;
            while (length < size && text[length] != '\0') {
                length++;
            }
            return std::string(text, length);
        }

    }

    std::vector<Profile> ListProfiles() {
        std::vector<Profile> profiles;
        if (R_FAILED(accountInitialize(AccountServiceType_Application))) {
            return profiles;
        }

        AccountUid uids[8]{};
        s32 total = 0;
        if (R_SUCCEEDED(accountListAllUsers(uids, 8, &total))) {
            for (s32 index = 0; index < total && index < 8; index++) {
                AccountProfile profile{};
                if (R_FAILED(accountGetProfile(&profile, uids[index]))) {
                    continue;
                }
                AccountUserData userdata{};
                AccountProfileBase base{};
                std::string nickname;
                if (R_SUCCEEDED(accountProfileGet(&profile, &userdata, &base))) {
                    nickname = FixedString(base.nickname, sizeof(base.nickname));
                }
                accountProfileClose(&profile);
                profiles.push_back(Profile{uids[index], nickname.empty() ? "Без имени" : nickname});
            }
        }
        accountExit();
        return profiles;
    }

}
