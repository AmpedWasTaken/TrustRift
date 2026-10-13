// TrustRift — independent Windows authorization boundary observer.
// Reads only the project's protected ProgramData fixture.
// Does not modify tokens, processes, registry, ACLs or OS configuration.
// A successful read is NOT itself proof of a security vulnerability.

#include <windows.h>
#include <sddl.h>
#include <iostream>
#include <string>
#include <vector>
#include <cstring>

namespace {
constexpr const char* kMarker = "TRUSTRIFT-BOUNDARY-MARKER-V1\n";

std::string narrow(const std::wstring& ws) {
    if (ws.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, ws.c_str(),
                               static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (n < 1) return "<invalid>";
    std::string value(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, ws.c_str(),
                        static_cast<int>(ws.size()), value.data(), n, nullptr, nullptr);
    return value;
}
std::string escape(const std::string& str) {
    std::string result = "\"";
    static const char hex[] = "0123456789abcdef";
    for (unsigned char c : str) {
        if (c == '"' || c == '\\') { result += '\\'; result += static_cast<char>(c); }
        else if (c == '\n') result += "\\n";
        else if (c == '\r') result += "\\r";
        else if (c < 32) {
            result += "\\u00";
            result += hex[c >> 4];
            result += hex[c & 15];
        } else result += static_cast<char>(c);
    }
    return result + "\"";
}
std::wstring programData() {
    DWORD len = GetEnvironmentVariableW(L"ProgramData", nullptr, 0);
    if (!len || len > 32768) return {};
    std::wstring out(len, L'\0');
    DWORD got = GetEnvironmentVariableW(L"ProgramData", out.data(), len);
    if (!got || got >= len) return {};
    out.resize(got);
    if (out.empty()) return {};
    if (out.back() == L'\\') out.pop_back();
    return out;
}
std::string ownSid(HANDLE token) {
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    if (size < sizeof(TOKEN_USER) || size > 65536) return {};
    std::vector<BYTE> b(size);
    if (!GetTokenInformation(token, TokenUser, b.data(), size, &size)) return {};
    auto* user = reinterpret_cast<const TOKEN_USER*>(b.data());
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(user->User.Sid, &text)) return {};
    std::string value = narrow(text);
    LocalFree(text);
    return value;
}
DWORD integrity(HANDLE token) {
    DWORD size = 0;
    GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &size);
    if (size < sizeof(TOKEN_MANDATORY_LABEL) || size > 65536) return 0;
    std::vector<BYTE> b(size);
    if (!GetTokenInformation(token, TokenIntegrityLevel, b.data(), size, &size)) return 0;
    const auto* label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(b.data());
    if (!IsValidSid(label->Label.Sid)) return 0;
    UCHAR count = *GetSidSubAuthorityCount(label->Label.Sid);
    if (count == 0) return 0;
    return *GetSidSubAuthority(label->Label.Sid, count - 1);
}
struct Token {
    bool readable = false;
    bool elevated = false;
    bool appContainer = false;
    DWORD rid = 0;
    std::string sid;
    unsigned long long logonId = 0;
};
Token ownToken() {
    Token result;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return result;
    result.readable = true;
    result.sid = ownSid(token);
    result.rid = integrity(token);
    TOKEN_ELEVATION elevation{};
    DWORD received = 0;
    if (GetTokenInformation(token, TokenElevation, &elevation,
                            sizeof(elevation), &received))
        result.elevated = elevation.TokenIsElevated != 0;
    DWORD inContainer = 0;
    if (GetTokenInformation(token, TokenIsAppContainer, &inContainer,
                            sizeof(inContainer), &received))
        result.appContainer = inContainer != 0;
    TOKEN_STATISTICS statistics{};
    if (GetTokenInformation(token, TokenStatistics, &statistics,
                            sizeof(statistics), &received)) {
        result.logonId = (static_cast<unsigned long long>(
            static_cast<unsigned long>(statistics.AuthenticationId.HighPart)) << 32)
            | static_cast<unsigned long>(statistics.AuthenticationId.LowPart);
    }
    CloseHandle(token);
    return result;
}
struct Version { DWORD major=0, minor=0, build=0, ubr=0; bool ubrRead=false; };
Version version() {
    Version v{};
    typedef LONG (WINAPI* RtlGetVersionFn)(PRTL_OSVERSIONINFOW);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        auto get = reinterpret_cast<RtlGetVersionFn>(GetProcAddress(ntdll, "RtlGetVersion"));
        if (get) {
            RTL_OSVERSIONINFOW info{};
            info.dwOSVersionInfoSize = sizeof(info);
            if (get(&info) == 0) {
                v.major=info.dwMajorVersion;
                v.minor=info.dwMinorVersion;
                v.build=info.dwBuildNumber;
            }
        }
    }
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_QUERY_VALUE, &key)
        == ERROR_SUCCESS) {
        DWORD type=0, length=sizeof(v.ubr);
        v.ubrRead = (RegQueryValueExW(key, L"UBR", nullptr, &type,
                      reinterpret_cast<BYTE*>(&v.ubr), &length) == ERROR_SUCCESS
                      && type == REG_DWORD && length == sizeof(v.ubr));
        RegCloseKey(key);
    }
    return v;
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
    // Deliberately only a fixed, project-owned harmless test marker path.
    if (argc != 3 || (wcscmp(argv[1], L"--phase") != 0)) {
        std::cerr << "Usage: boundary_probe.exe --phase baseline|candidate|patched\n";
        return 2;
    }
    const std::wstring phase = argv[2];
    if (phase != L"baseline" && phase != L"candidate" && phase != L"patched") {
        std::cerr << "Invalid research phase\n";
        return 2;
    }
    std::wstring data = programData();
    if (data.empty()) {
        std::cerr << "ProgramData environment unavailable\n";
        return 2;
    }
    const std::wstring target = data + L"\\TrustRift\\boundary-marker.txt";
    const Token token = ownToken();
    const Version os = version();
    if (!token.readable || token.sid.empty() || !os.build) {
        std::cerr << "Could not retrieve Windows token or OS build\n";
        return 2;
    }

    HANDLE file = CreateFileW(target.c_str(), GENERIC_READ, FILE_SHARE_READ,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    const bool opened = file != INVALID_HANDLE_VALUE;
    const DWORD error = opened ? ERROR_SUCCESS : GetLastError();
    bool marker = false;
    if (opened) {
        char buffer[128]{};
        DWORD bytes = 0;
        const BOOL readOk = ReadFile(file, buffer, sizeof(buffer), &bytes, nullptr);
        CloseHandle(file);
        marker = readOk && bytes == strlen(kMarker) &&
                 memcmp(buffer, kMarker, bytes) == 0;
    }
    const std::string observation = !opened
        ? (error == ERROR_ACCESS_DENIED ? "ACCESS_DENIED" :
            (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND
             ? "FIXTURE_MISSING" : "OPEN_ERROR"))
        : (marker ? "MARKER_READ_AND_VERIFIED" : "OPENED_BUT_MARKER_INVALID");

    std::cout << "{"
              << "\"schema\":\"trustrift.boundary.v1\","
              << "\"phase\":" << escape(narrow(phase)) << ","
              << "\"process_id\":" << GetCurrentProcessId() << ","
              << "\"os\":{\"major\":" << os.major << ",\"minor\":" << os.minor
              << ",\"build\":" << os.build << ",\"ubr\":" << os.ubr
              << ",\"ubr_read\":" << (os.ubrRead ? "true" : "false") << "},"
              << "\"token\":{\"user_sid\":" << escape(token.sid)
              << ",\"logon_id\":" << token.logonId
              << ",\"integrity_rid\":" << token.rid
              << ",\"elevated\":" << (token.elevated ? "true" : "false")
              << ",\"app_container\":" << (token.appContainer ? "true" : "false")
              << "},"
              << "\"access\":{\"operation\":\"read_own_lab_marker\","
              << "\"fixture\":\"%ProgramData%/TrustRift/boundary-marker.txt\","
              << "\"result\":" << escape(observation)
              << ",\"win32_error\":" << error
              << ",\"opened\":" << (opened ? "true" : "false")
              << ",\"marker_verified\":" << (marker ? "true" : "false") << "},"
              << "\"exploit_executed\":false,"
              << "\"privilege_escalation_confirmed\":false"
              << "}\n";
    // Non-zero only means test setup/runtime failed; ACCESS_DENIED is a valid observation.
    return (observation == "FIXTURE_MISSING" || observation == "OPEN_ERROR" ||
            observation == "OPENED_BUT_MARKER_INVALID") ? 1 : 0;
}
