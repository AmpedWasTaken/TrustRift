// TrustRift read-only Windows token facts.
//
// Queries only this program's own token. Never requests another process's
// token, changes privileges, impersonates or crosses a security boundary.
#include <windows.h>
#include <sddl.h>
#include <iostream>
#include <vector>

struct Facts {
    bool queried = false;
    bool elevated = false;
    bool appContainer = false;
    DWORD integrityRid = 0;
    DWORD elevationType = 0;
};

Facts inspect() {
    Facts out;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return out;
    out.queried = true;
    DWORD needed = 0;
    TOKEN_ELEVATION elevation{};
    if (GetTokenInformation(token, TokenElevation, &elevation,
                            sizeof(elevation), &needed))
        out.elevated = elevation.TokenIsElevated != 0;

    DWORD inContainer = 0;
    if (GetTokenInformation(token, TokenIsAppContainer, &inContainer,
                            sizeof(inContainer), &needed))
        out.appContainer = inContainer != 0;

    TOKEN_ELEVATION_TYPE type = TokenElevationTypeDefault;
    if (GetTokenInformation(token, TokenElevationType, &type,
                            sizeof(type), &needed))
        out.elevationType = static_cast<DWORD>(type);

    needed = 0;
    GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &needed);
    if (needed > 0 && needed < 64 * 1024) {
        std::vector<BYTE> bytes(needed);
        if (GetTokenInformation(token, TokenIntegrityLevel, bytes.data(),
                                needed, &needed)) {
            auto* label = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(bytes.data());
            if (IsValidSid(label->Label.Sid)) {
                const UCHAR n = *GetSidSubAuthorityCount(label->Label.Sid);
                if (n > 0)
                    out.integrityRid = *GetSidSubAuthority(label->Label.Sid, n - 1);
            }
        }
    }
    CloseHandle(token);
    return out;
}

int main() {
    const Facts f = inspect();
    std::cout << "{"
              << "\"schema\":\"trustrift.token.v1\","
              << "\"process_id\":" << GetCurrentProcessId() << ","
              << "\"token_query_succeeded\":" << (f.queried ? "true" : "false") << ","
              << "\"elevated\":" << (f.elevated ? "true" : "false") << ","
              << "\"app_container\":" << (f.appContainer ? "true" : "false") << ","
              << "\"integrity_rid\":" << f.integrityRid << ","
              << "\"elevation_type\":" << f.elevationType << ","
              << "\"crossed_any_boundary\":false,"
              << "\"exploited_any_cve\":false"
              << "}\n";
    return f.queried ? 0 : 2;
}
