// Four-stage, real Win32 authorization demonstration.
//
// IMPORTANT: This is NOT an exploit for an actual Windows CVE.
// Stage 3 is an authorized ACL restoration by the file owner, not LPE.
// No privilege/token manipulation, arbitrary target access or shellcode.
//
// Windows 10/11, C++17. Uses only the current user's temporary test file.

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <iostream>
#include <string>
#include <vector>

namespace {
constexpr const char* kProof = "ATTACK-CHAIN2-PROOF\n";

std::string utf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int len = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                       value.c_str(), static_cast<int>(value.size()),
                                       nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string output(static_cast<size_t>(len), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                           value.c_str(), static_cast<int>(value.size()),
                           output.data(), len, nullptr, nullptr) != len) return {};
    return output;
}

std::string quote(const std::string& s) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string r = "\"";
    for (unsigned char c : s) {
        switch (c) {
            case '\\': r += "\\\\"; break;
            case '"': r += "\\\""; break;
            case '\n': r += "\\n"; break;
            case '\r': r += "\\r"; break;
            case '\t': r += "\\t"; break;
            default:
                if (c < 32) { r += "\\u00"; r += hex[c >> 4]; r += hex[c & 15]; }
                else r += static_cast<char>(c);
        }
    }
    return r + "\"";
}

struct TokenFacts {
    bool available = false;
    bool elevated = false;
    DWORD integrityRid = 0;
};

TokenFacts ownToken() {
    TokenFacts facts;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return facts;
    facts.available = true;
    DWORD bytes = 0;
    TOKEN_ELEVATION elevation{};
    if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &bytes))
        facts.elevated = elevation.TokenIsElevated != 0;
    GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &bytes);
    if (bytes && bytes < 65536) {
        std::vector<BYTE> storage(bytes);
        if (GetTokenInformation(token, TokenIntegrityLevel,
                                storage.data(), bytes, &bytes)) {
            auto* label = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(storage.data());
            if (IsValidSid(label->Label.Sid)) {
                UCHAR count = *GetSidSubAuthorityCount(label->Label.Sid);
                if (count) facts.integrityRid = *GetSidSubAuthority(label->Label.Sid, count - 1);
            }
        }
    }
    CloseHandle(token);
    return facts;
}

void emit(int stage, const char* name, bool pass, const char* observation,
          DWORD error = 0, const std::wstring& artifact = L"") {
    std::cout << "{\"stage\":" << stage << ",\"name\":" << quote(name)
              << ",\"pass\":" << (pass ? "true" : "false")
              << ",\"observation\":" << quote(observation)
              << ",\"win32_error\":" << error;
    if (!artifact.empty())
        std::cout << ",\"artifact\":" << quote(utf8(artifact));
    std::cout << "}\n";
}

bool child() {
    const TokenFacts t = ownToken();
    // A genuine Windows child process and token query, never a simulated result.
    std::cout << "{\"kind\":\"child\",\"pid\":" << GetCurrentProcessId()
              << ",\"token_available\":" << (t.available ? "true" : "false")
              << ",\"elevated\":" << (t.elevated ? "true" : "false")
              << ",\"integrity_rid\":" << t.integrityRid << "}\n";
    return t.available;
}

bool runChild() {
    wchar_t exe[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    if (!n || n >= MAX_PATH) return false;
    std::wstring command = L"\"" + std::wstring(exe) + L"\" --child";
    std::vector<wchar_t> writable(command.begin(), command.end());
    writable.push_back(L'\0');

    STARTUPINFOW start{};
    start.cb = sizeof(start);
    PROCESS_INFORMATION proc{};
    if (!CreateProcessW(exe, writable.data(), nullptr, nullptr, FALSE, 0,
                        nullptr, nullptr, &start, &proc))
        return false;

    const DWORD waited = WaitForSingleObject(proc.hProcess, 15000);
    DWORD exitCode = 1;
    bool success = waited == WAIT_OBJECT_0 &&
                   GetExitCodeProcess(proc.hProcess, &exitCode) &&
                   exitCode == 0;
    if (waited == WAIT_TIMEOUT) {
        TerminateProcess(proc.hProcess, 2); // terminate only our own controlled child
        WaitForSingleObject(proc.hProcess, 2000);
    }
    CloseHandle(proc.hThread);
    CloseHandle(proc.hProcess);
    return success;
}

std::wstring fixturePath() {
    wchar_t temp[MAX_PATH + 2]{};
    DWORD length = GetTempPathW(MAX_PATH + 1, temp);
    if (!length || length > MAX_PATH) return {};
    std::wstring path(temp);
    path += L"attack-chain2-test-" + std::to_wstring(GetCurrentProcessId());
    path += L"-" + std::to_wstring(GetTickCount64()) + L".txt";
    return path;
}

bool verifyMarker(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    char text[256]{};
    DWORD read = 0;
    BOOL ok = ReadFile(h, text, sizeof(text) - 1, &read, nullptr);
    CloseHandle(h);
    return ok && std::string(text, static_cast<size_t>(read)).find(kProof) != std::string::npos;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc == 2 && std::wstring(argv[1]) == L"--child")
        return child() ? 0 : 1;
    if (argc != 1) {
        std::cerr << "Usage: attack_chain2.exe\n";
        return 2;
    }

    // Stage 1 — actual CreateProcessW, not a vulnerability or arbitrary execution.
    const bool launched = runChild();
    emit(1, "initial-execution", launched,
         launched ? "Created child process and queried its real Windows token"
                  : "Failed to run controlled child process",
         launched ? 0 : GetLastError());
    if (!launched) return 1;

    // Own test file only. Never open arbitrary caller-supplied paths.
    const std::wstring path = fixturePath();
    if (path.empty()) {
        emit(2, "boundary-check", false, "Failed to resolve current-user temporary directory");
        return 1;
    }
    HANDLE fixture = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                                 nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (fixture == INVALID_HANDLE_VALUE) {
        emit(2, "boundary-check", false, "Could not create owned test file", GetLastError());
        return 1;
    }
    CloseHandle(fixture);

    PACL originalDacl = nullptr;
    PACL deniedDacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    bool aclModified = false;
    auto cleanup = [&]() {
        if (aclModified && descriptor) {
            SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()),
                                  SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                  nullptr, nullptr, originalDacl, nullptr);
        }
        if (deniedDacl) LocalFree(deniedDacl);
        if (descriptor) LocalFree(descriptor);
    };

    DWORD err = GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()),
                                      SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                      nullptr, nullptr, &originalDacl, nullptr, &descriptor);
    if (err != ERROR_SUCCESS || !descriptor || !originalDacl) {
        emit(2, "boundary-check", false, "Unable to preserve original file DACL", err);
        cleanup();
        return 1;
    }

    BYTE sidStorage[SECURITY_MAX_SID_SIZE]{};
    DWORD sidSize = sizeof(sidStorage);
    if (!CreateWellKnownSid(WinWorldSid, nullptr, sidStorage, &sidSize)) {
        err = GetLastError();
        emit(2, "boundary-check", false, "Failed to construct Everyone SID", err);
        cleanup();
        return 1;
    }

    EXPLICIT_ACCESSW deny{};
    deny.grfAccessPermissions = FILE_WRITE_DATA | FILE_APPEND_DATA;
    deny.grfAccessMode = DENY_ACCESS;
    deny.grfInheritance = NO_INHERITANCE;
    deny.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    deny.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    deny.Trustee.ptstrName = reinterpret_cast<LPWSTR>(sidStorage);

    err = SetEntriesInAclW(1, &deny, originalDacl, &deniedDacl);
    if (err != ERROR_SUCCESS) {
        emit(2, "boundary-check", false, "Failed to prepare deny-write ACE", err);
        cleanup();
        return 1;
    }
    err = SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()),
                                SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                nullptr, nullptr, deniedDacl, nullptr);
    if (err != ERROR_SUCCESS) {
        emit(2, "boundary-check", false, "Failed to apply deny-write ACL", err);
        cleanup();
        return 1;
    }
    aclModified = true;

    SetLastError(ERROR_SUCCESS);
    HANDLE blocked = CreateFileW(path.c_str(), FILE_WRITE_DATA,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    const DWORD deniedError = blocked == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
    if (blocked != INVALID_HANDLE_VALUE) CloseHandle(blocked);
    const bool accessDenied = deniedError == ERROR_ACCESS_DENIED;
    emit(2, "boundary-check", accessDenied,
         accessDenied ? "Actual CreateFileW rejected write access under a deny-write DACL"
                      : "Expected Windows access-denied result was not observed",
         deniedError);
    if (!accessDenied) { cleanup(); return 1; }

    // Stage 3 — legitimate restoration by the file owner. NOT privilege escalation.
    const TokenFacts before = ownToken();
    err = SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()),
                                SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                nullptr, nullptr, originalDacl, nullptr);
    if (err == ERROR_SUCCESS) aclModified = false;
    const TokenFacts after = ownToken();
    const bool restored = err == ERROR_SUCCESS &&
                          before.available && after.available &&
                          before.elevated == after.elevated &&
                          before.integrityRid == after.integrityRid;
    emit(3, "authorized-acl-restoration", restored,
         restored ? "Original ACL restored by authorized caller; token integrity/elevation unchanged"
                  : "ACL restoration or unchanged-token verification failed", err);
    if (!restored) { cleanup(); return 1; }

    // Stage 4 — write and read back a harmless proof marker in our own temp file.
    HANDLE writable = CreateFileW(path.c_str(), GENERIC_WRITE | GENERIC_READ,
                                  FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL, nullptr);
    if (writable == INVALID_HANDLE_VALUE) {
        emit(4, "proof-of-impact", false, "Could not open owned test file for proof", GetLastError());
        cleanup();
        return 1;
    }
    const DWORD expected = static_cast<DWORD>(std::string(kProof).size());
    DWORD wrote = 0;
    const BOOL written = WriteFile(writable, kProof, expected, &wrote, nullptr);
    FlushFileBuffers(writable);
    CloseHandle(writable);
    const bool verified = written && wrote == expected && verifyMarker(path);
    emit(4, "proof-of-impact", verified,
         verified ? "Wrote harmless marker to owned file and independently read it back"
                  : "Marker write/read-back verification failed",
         verified ? 0 : GetLastError(), path);
    cleanup();
    return verified ? 0 : 1;
}
