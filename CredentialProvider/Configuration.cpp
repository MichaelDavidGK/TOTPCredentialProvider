/* TOTP Credential Provider
 * Configuration.cpp — Registry-based configuration implementation
 *
 * Copyright 2026 — Apache License, Version 2.0
 */

#include "Configuration.h"
#include "Logger.h"
#include <algorithm>

using namespace std;

// Registry path: HKLM\SOFTWARE\Classes\CLSID\{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}
const wstring Configuration::registryPath =
    L"SOFTWARE\\Classes\\CLSID\\{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}";

Configuration::Configuration()
{
    // Read TOTP settings
    totpDigits = ReadRegDword(HKEY_LOCAL_MACHINE, registryPath, L"totp_digits", 6);
    totpPeriod = ReadRegDword(HKEY_LOCAL_MACHINE, registryPath, L"totp_period", 30);
    totpWindow = ReadRegDword(HKEY_LOCAL_MACHINE, registryPath, L"totp_window", 1);

    // Clamp values to sane ranges
    if (totpDigits < 6) totpDigits = 6;
    if (totpDigits > 8) totpDigits = 8;
    if (totpPeriod < 15) totpPeriod = 15;
    if (totpPeriod > 120) totpPeriod = 120;
    if (totpWindow < 0) totpWindow = 0;
    if (totpWindow > 5) totpWindow = 5;

    // Display text
    wstring tmp;
    tmp = ReadRegString(HKEY_LOCAL_MACHINE, registryPath, L"login_text", L"");
    if (!tmp.empty()) loginText = tmp;

    tmp = ReadRegString(HKEY_LOCAL_MACHINE, registryPath, L"issuer_name", L"");
    if (!tmp.empty()) issuerName = tmp;

    otpFieldText     = ReadRegString(HKEY_LOCAL_MACHINE, registryPath, L"otp_text", L"");
    passFieldText    = ReadRegString(HKEY_LOCAL_MACHINE, registryPath, L"password_text", L"");
    usernameFieldText = ReadRegString(HKEY_LOCAL_MACHINE, registryPath, L"username_text", L"");

    // Behavior
    bitmapPath          = ReadRegString(HKEY_LOCAL_MACHINE, registryPath, L"v1_bitmap_path", L"");
    excludedAccount     = ReadRegString(HKEY_LOCAL_MACHINE, registryPath, L"excluded_account", L"");
    releaseLog          = ReadRegDword(HKEY_LOCAL_MACHINE, registryPath, L"release_log", 0) != 0;
    noDefault           = ReadRegDword(HKEY_LOCAL_MACHINE, registryPath, L"no_default", 0) != 0;
    requireOnUnlock     = ReadRegDword(HKEY_LOCAL_MACHINE, registryPath, L"require_on_unlock", 1) != 0;
    rdpOnly             = ReadRegDword(HKEY_LOCAL_MACHINE, registryPath, L"rdp_only", 0) != 0;
    verifyPasswordFirst = ReadRegDword(HKEY_LOCAL_MACHINE, registryPath, L"verify_password_first", 1) != 0;

    Logger::Get().enabled = releaseLog;
}

void Configuration::PrintConfiguration()
{
    DebugPrint("--- TOTP CP Configuration ---");
    DebugPrint(L"Login text: " + loginText);
    DebugPrint(L"Issuer: " + issuerName);
    DebugPrint(L"TOTP digits: " + to_wstring(totpDigits));
    DebugPrint(L"TOTP period: " + to_wstring(totpPeriod));
    DebugPrint(L"TOTP window: " + to_wstring(totpWindow));
    DebugPrint(L"Bitmap path: " + bitmapPath);
    DebugPrint(L"Excluded account: " + excludedAccount);
    DebugPrint(L"Release log: " + wstring(releaseLog ? L"true" : L"false"));
    DebugPrint("-----------------------------");
}

bool Configuration::IsAccountExcluded(const std::wstring& username, const std::wstring& domain) const
{
    if (excludedAccount.empty()) return false;

    auto normalize = [](std::wstring s) {
        size_t a = s.find_first_not_of(L" \t\r\n");
        if (a == std::wstring::npos) return std::wstring();
        size_t b = s.find_last_not_of(L" \t\r\n");
        s = s.substr(a, b - a + 1);
        std::transform(s.begin(), s.end(), s.begin(),
            [](wchar_t c) { return static_cast<wchar_t>(towupper(c)); });
        return s;
    };

    std::wstring userNorm = normalize(username);
    std::wstring bareUser = userNorm;
    size_t slash = bareUser.find(L'\\');
    if (slash != std::wstring::npos)
        bareUser = bareUser.substr(slash + 1);

    std::wstring domNorm = normalize(domain);
    std::wstring fullNorm = (!domNorm.empty() && slash == std::wstring::npos)
        ? (domNorm + L"\\" + userNorm)
        : userNorm;

    // Split excludedAccount by ',' or ';' to support multiple excluded accounts
    size_t start = 0;
    while (start <= excludedAccount.size())
    {
        size_t sep = excludedAccount.find_first_of(L",;", start);
        std::wstring token = (sep == std::wstring::npos)
            ? excludedAccount.substr(start)
            : excludedAccount.substr(start, sep - start);

        std::wstring exNorm = normalize(token);
        if (!exNorm.empty())
        {
            if (exNorm == fullNorm || exNorm == userNorm || exNorm == bareUser)
                return true;
        }

        if (sep == std::wstring::npos) break;
        start = sep + 1;
    }

    return false;
}

// ---------------------------------------------------------------------------
// Registry read helpers
// ---------------------------------------------------------------------------
wstring Configuration::ReadRegString(HKEY hRoot, const wstring& path,
    const wstring& name, const wstring& defaultVal)
{
    HKEY hKey;
    if (RegOpenKeyExW(hRoot, path.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS)
        return defaultVal;

    wchar_t buffer[1024] = { 0 };
    DWORD bufSize = sizeof(buffer);
    DWORD type = 0;

    LONG result = RegQueryValueExW(hKey, name.c_str(), nullptr, &type,
        reinterpret_cast<LPBYTE>(buffer), &bufSize);
    RegCloseKey(hKey);

    if (result == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ))
        return wstring(buffer);

    return defaultVal;
}

int Configuration::ReadRegDword(HKEY hRoot, const wstring& path,
    const wstring& name, int defaultVal)
{
    HKEY hKey;
    if (RegOpenKeyExW(hRoot, path.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS)
        return defaultVal;

    DWORD value = 0;
    DWORD size = sizeof(DWORD);
    DWORD type = 0;

    LONG result = RegQueryValueExW(hKey, name.c_str(), nullptr, &type,
        reinterpret_cast<LPBYTE>(&value), &size);
    RegCloseKey(hKey);

    if (result == ERROR_SUCCESS && type == REG_DWORD)
        return static_cast<int>(value);

    return defaultVal;
}
