/* TOTP Credential Provider — TOTPManager.exe (Unified Modern Fluent UI)
 *
 * All-in-one modern Windows 10/11 GUI (follows Windows Light/Dark theme) for:
 *   1. Setup & Settings (Install/Uninstall, all registry config, multi-excluded, scenarios, password check, logging)
 *   2. Tile Picture (Square preview matching Windows tile, PNG/JPG/BMP/GIF -> 128x128 BMP)
 *   3. Users Overview (All accounts at a glance with quick actions & ACL hardening)
 *   4. TOTP Enrollment (Inline QR code, Base32 key, live verify, reset)
 *   5. Backup Codes (Optional single-use codes: 6/8/10, click-to-copy, Save .txt, Clear)
 *   6. Diagnostics & Logs (Clock/w32time/DLL/ACL health, Login Dry-Run, Live Log Viewer)
 *
 * Copyright 2026 — Apache License, Version 2.0
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif

#include <windows.h>
#include <windowsx.h>
#include <commdlg.h>
#include <dwmapi.h>
#include <gdiplus.h>
#include <lm.h>
#include <shlwapi.h>
#include <shellapi.h>

#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <algorithm>
#include <memory>

#include "manager_resource.h"
#include "../CredentialProvider/SecretStore.h"
#include "../CredentialProvider/TOTPEngine.h"
#include "../CredentialProvider/QRCode.h"

#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")

namespace
{
    constexpr int BASE_W = 920;
    constexpr int BASE_H = 680;
    constexpr float SIDEBAR_W = 210.0f;

    static const wchar_t* DLL_FILENAME        = L"TOTPCredentialProvider.dll";
    static const wchar_t* PROVIDER_NAME       = L"TOTP Credential Provider";
    static const wchar_t* REG_CP_PATH         = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}";
    static const wchar_t* REG_CLSID_PATH      = L"SOFTWARE\\Classes\\CLSID\\{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}";
    static const wchar_t* REG_INPROC_PATH     = L"SOFTWARE\\Classes\\CLSID\\{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}\\InprocServer32";
    static const wchar_t* REG_SECRETS_PATH    = L"SOFTWARE\\TOTPCredentialProvider";

    static const wchar_t* FILTER_DLL_FILENAME = L"TOTPCredentialProviderFilter.dll";
    static const wchar_t* FILTER_NAME         = L"TOTP Credential Provider Filter";
    static const wchar_t* REG_FILTER_PATH     = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Provider Filters\\{B1C2D3E4-F5A6-4B7C-8D9E-0F1A2B3C4D5E}";
    static const wchar_t* REG_FILTER_CLSID    = L"SOFTWARE\\Classes\\CLSID\\{B1C2D3E4-F5A6-4B7C-8D9E-0F1A2B3C4D5E}";
    static const wchar_t* REG_FILTER_INPROC   = L"SOFTWARE\\Classes\\CLSID\\{B1C2D3E4-F5A6-4B7C-8D9E-0F1A2B3C4D5E}\\InprocServer32";

    static const wchar_t* CUSTOM_BITMAP_DIR   = L"C:\\ProgramData\\TOTPCredentialProvider";
    static const wchar_t* CUSTOM_BITMAP_PATH  = L"C:\\ProgramData\\TOTPCredentialProvider\\tileimage.bmp";
    static const wchar_t* LOG_FILE_PATH       = L"C:\\totp-credential-provider.log";

    enum TabId
    {
        TAB_SETUP = 0,
        TAB_PICTURE = 1,
        TAB_USERS = 2,
        TAB_ENROLL = 3,
        TAB_BACKUP = 4,
        TAB_DIAG = 5
    };

    enum CtrlId
    {
        IDC_EDIT_ISSUER = 2001,
        IDC_EDIT_LOGINTEXT = 2002,
        IDC_EDIT_LBL_USER = 2003,
        IDC_EDIT_LBL_PASS = 2004,
        IDC_EDIT_LBL_OTP = 2005,
        IDC_EDIT_VERIFY_OTP = 2006,
        IDC_EDIT_DIAG_PASS = 2007,
        IDC_EDIT_DIAG_OTP = 2008
    };

    enum HitId
    {
        HIT_NONE = 0,
        // Sidebar
        HIT_NAV_SETUP = 1,
        HIT_NAV_PICTURE = 2,
        HIT_NAV_USERS = 3,
        HIT_NAV_ENROLL = 4,
        HIT_NAV_BACKUP = 5,
        HIT_NAV_DIAG = 6,
        HIT_THEME_CYCLE = 7,
        // Setup tab
        HIT_BTN_INSTALL = 10,
        HIT_BTN_UNINSTALL = 11,
        HIT_TOGGLE_REMOVE_SECRETS = 12,
        HIT_EXCLUDED_DROPDOWN = 13,
        HIT_DIGITS_6 = 14,
        HIT_DIGITS_8 = 15,
        HIT_PER_15 = 16,
        HIT_PER_30 = 17,
        HIT_PER_60 = 18,
        HIT_WIN_0 = 19,
        HIT_WIN_1 = 20,
        HIT_WIN_2 = 21,
        HIT_TOGGLE_UNLOCK = 22,
        HIT_TOGGLE_RDPONLY = 23,
        HIT_TOGGLE_PWFIRST = 24,
        HIT_TOGGLE_NODEFAULT = 25,
        HIT_TOGGLE_LOG = 26,
        HIT_BTN_SAVE_CFG = 27,
        // Picture tab
        HIT_BTN_PICK_PIC = 30,
        HIT_BTN_RESET_PIC = 31,
        // Users overview tab
        HIT_USERS_REFRESH = 35,
        HIT_USERS_HARDEN = 36,
        // Enrollment tab
        HIT_ENROLL_USER_DROP = 40,
        HIT_ENROLL_REFRESH = 41,
        HIT_BTN_ENROLL_GEN = 42,
        HIT_BTN_ENROLL_COPYKEY = 43,
        HIT_BTN_ENROLL_VERIFY = 44,
        HIT_BTN_ENROLL_RESET = 45,
        // Backup codes tab
        HIT_BK_USER_DROP = 50,
        HIT_BK_REFRESH = 51,
        HIT_BK_COUNT_6 = 52,
        HIT_BK_COUNT_8 = 53,
        HIT_BK_COUNT_10 = 54,
        HIT_BK_GEN = 55,
        HIT_BK_COPY = 56,
        HIT_BK_SAVE = 57,
        HIT_BK_CLEAR = 58,
        // Diagnostics tab
        HIT_DIAG_HARDEN = 60,
        HIT_DIAG_USER_DROP = 61,
        HIT_DIAG_TEST = 62,
        HIT_DIAG_LOG_REFRESH = 63,
        HIT_DIAG_LOG_OPEN = 64,
        HIT_DIAG_LOG_CLEAR = 65,
        // Dynamic ranges
        HIT_BK_CODE_BASE = 100,       // 100..119
        HIT_USR_ENROLL_BASE = 200,    // 200..299
        HIT_USR_BACKUP_BASE = 300,    // 300..399
        HIT_USR_EXCL_BASE = 400       // 400..499
    };

    struct UserEntry
    {
        std::wstring username;
        std::wstring sid;
        bool enrolled = false;
        int backupCount = 0;
        bool excluded = false;
    };

    struct HitRect
    {
        int id = HIT_NONE;
        Gdiplus::RectF rect;
        bool enabled = true;
    };

    struct ThemePalette
    {
        bool isDark;
        Gdiplus::Color bg;
        Gdiplus::Color sidebar;
        Gdiplus::Color sidebarDiv;
        Gdiplus::Color card;
        Gdiplus::Color cardBorder;
        Gdiplus::Color input;
        COLORREF       inputRgb;
        COLORREF       inputTextRgb;
        Gdiplus::Color chip;
        Gdiplus::Color chipHover;
        Gdiplus::Color textPrimary;
        Gdiplus::Color textSecondary;
        Gdiplus::Color textMuted;
        Gdiplus::Color accent;
        Gdiplus::Color accentHover;
        Gdiplus::Color accentPress;
        Gdiplus::Color accentText;
        Gdiplus::Color navActive;
        Gdiplus::Color navHover;
        Gdiplus::Color btnSec;
        Gdiplus::Color btnSecHover;
        Gdiplus::Color btnSecPress;
        Gdiplus::Color btnDisabled;
        Gdiplus::Color textDisabled;
        Gdiplus::Color dangerBg;
        Gdiplus::Color dangerHover;
        Gdiplus::Color dangerBorder;
        Gdiplus::Color dangerText;
        Gdiplus::Color greenBg;
        Gdiplus::Color greenText;
        Gdiplus::Color amberBg;
        Gdiplus::Color amberBorder;
        Gdiplus::Color amberText;
        Gdiplus::Color bluePillBg;
        Gdiplus::Color bluePillText;
    };

    ThemePalette MakeDarkPalette()
    {
        return {
            true,
            {255, 20, 23, 29},
            {255, 25, 29, 37},
            {255, 42, 48, 60},
            {255, 30, 34, 43},
            {255, 48, 55, 69},
            {255, 21, 24, 31},
            RGB(21, 24, 31),
            RGB(243, 244, 246),
            {255, 21, 25, 33},
            {255, 31, 37, 50},
            {255, 243, 244, 246},
            {255, 156, 163, 175},
            {255, 112, 120, 136},
            {255, 59, 130, 246},
            {255, 96, 165, 250},
            {255, 37, 99, 235},
            {255, 255, 255, 255},
            {255, 36, 44, 58},
            {255, 31, 37, 48},
            {255, 42, 48, 60},
            {255, 55, 63, 79},
            {255, 34, 39, 49},
            {255, 33, 37, 45},
            {255, 90, 96, 110},
            {255, 58, 26, 33},
            {255, 78, 34, 43},
            {255, 148, 52, 64},
            {255, 252, 165, 165},
            {255, 20, 56, 40},
            {255, 74, 222, 128},
            {255, 60, 44, 19},
            {255, 132, 95, 32},
            {255, 251, 191, 36},
            {255, 26, 46, 78},
            {255, 147, 197, 253}
        };
    }

    ThemePalette MakeLightPalette()
    {
        return {
            false,
            {255, 243, 245, 249},
            {255, 234, 238, 245},
            {255, 214, 220, 230},
            {255, 255, 255, 255},
            {255, 218, 224, 234},
            {255, 249, 250, 252},
            RGB(249, 250, 252),
            RGB(17, 24, 39),
            {255, 243, 246, 250},
            {255, 232, 238, 248},
            {255, 17, 24, 39},
            {255, 75, 85, 99},
            {255, 107, 114, 128},
            {255, 37, 99, 235},
            {255, 59, 130, 246},
            {255, 29, 78, 216},
            {255, 255, 255, 255},
            {255, 219, 230, 248},
            {255, 226, 232, 243},
            {255, 235, 239, 246},
            {255, 222, 228, 238},
            {255, 210, 218, 230},
            {255, 238, 240, 244},
            {255, 156, 163, 175},
            {255, 254, 226, 226},
            {255, 254, 202, 202},
            {255, 239, 68, 68},
            {255, 185, 28, 28},
            {255, 220, 252, 231},
            {255, 21, 128, 61},
            {255, 254, 243, 199},
            {255, 217, 119, 6},
            {255, 146, 64, 14},
            {255, 219, 234, 254},
            {255, 29, 78, 216}
        };
    }

    bool IsWindowsDarkModePreferred()
    {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            0, KEY_READ, &hKey) != ERROR_SUCCESS)
            return true;
        DWORD val = 0, size = sizeof(DWORD), type = 0;
        LONG res = RegQueryValueExW(hKey, L"AppsUseLightTheme", nullptr, &type,
            reinterpret_cast<LPBYTE>(&val), &size);
        RegCloseKey(hKey);
        if (res == ERROR_SUCCESS && type == REG_DWORD)
            return (val == 0);
        return true;
    }

    void AddRoundedRect(Gdiplus::GraphicsPath& path, const Gdiplus::RectF& r, float radius)
    {
        float d = radius * 2.0f;
        if (d > r.Width) d = r.Width;
        if (d > r.Height) d = r.Height;
        path.AddArc(r.X, r.Y, d, d, 180.0f, 90.0f);
        path.AddArc(r.X + r.Width - d, r.Y, d, d, 270.0f, 90.0f);
        path.AddArc(r.X + r.Width - d, r.Y + r.Height - d, d, d, 0.0f, 90.0f);
        path.AddArc(r.X, r.Y + r.Height - d, d, d, 90.0f, 90.0f);
        path.CloseFigure();
    }

    void FillRoundedRect(Gdiplus::Graphics& g, const Gdiplus::RectF& r, float radius, const Gdiplus::Color& fill)
    {
        Gdiplus::GraphicsPath path;
        AddRoundedRect(path, r, radius);
        Gdiplus::SolidBrush brush(fill);
        g.FillPath(&brush, &path);
    }

    void DrawRoundedRect(Gdiplus::Graphics& g, const Gdiplus::RectF& r, float radius,
        const Gdiplus::Color& stroke, float width = 1.0f)
    {
        Gdiplus::GraphicsPath path;
        AddRoundedRect(path, r, radius);
        Gdiplus::Pen pen(stroke, width);
        g.DrawPath(&pen, &path);
    }

    // -----------------------------------------------------------------------
    // System / Registry / String Helpers
    // -----------------------------------------------------------------------
    std::wstring TrimWS(const std::wstring& s)
    {
        size_t a = s.find_first_not_of(L" \t\r\n");
        if (a == std::wstring::npos) return L"";
        size_t b = s.find_last_not_of(L" \t\r\n");
        return s.substr(a, b - a + 1);
    }

    std::vector<std::wstring> SplitExcludedList(const std::wstring& raw)
    {
        std::vector<std::wstring> out;
        size_t start = 0;
        while (start <= raw.size())
        {
            size_t sep = raw.find_first_of(L",;", start);
            std::wstring tok = TrimWS(sep == std::wstring::npos ? raw.substr(start) : raw.substr(start, sep - start));
            if (!tok.empty()) out.push_back(tok);
            if (sep == std::wstring::npos) break;
            start = sep + 1;
        }
        return out;
    }

    std::wstring JoinExcludedList(const std::vector<std::wstring>& items)
    {
        std::wstring res;
        for (size_t i = 0; i < items.size(); ++i)
        {
            if (i > 0) res += L";";
            res += items[i];
        }
        return res;
    }

    bool IsUserInExcludedList(const std::wstring& excludedRaw, const std::wstring& username)
    {
        auto items = SplitExcludedList(excludedRaw);
        for (const auto& item : items)
        {
            std::wstring bare = item;
            size_t sl = bare.find(L'\\');
            if (sl != std::wstring::npos) bare = bare.substr(sl + 1);
            if (_wcsicmp(bare.c_str(), username.c_str()) == 0 ||
                _wcsicmp(item.c_str(), username.c_str()) == 0)
                return true;
        }
        return false;
    }

    std::wstring ToggleUserInExcludedList(const std::wstring& excludedRaw, const std::wstring& username)
    {
        auto items = SplitExcludedList(excludedRaw);
        std::vector<std::wstring> next;
        bool removed = false;
        for (const auto& item : items)
        {
            std::wstring bare = item;
            size_t sl = bare.find(L'\\');
            if (sl != std::wstring::npos) bare = bare.substr(sl + 1);
            if (_wcsicmp(bare.c_str(), username.c_str()) == 0 ||
                _wcsicmp(item.c_str(), username.c_str()) == 0)
            {
                removed = true;
            }
            else
            {
                next.push_back(item);
            }
        }
        if (!removed) next.push_back(username);
        return JoinExcludedList(next);
    }

    std::wstring GetSystem32Path()
    {
        wchar_t sysDir[MAX_PATH] = {};
        GetSystemDirectoryW(sysDir, MAX_PATH);
        return sysDir;
    }

    std::wstring GetComputerNameStr()
    {
        wchar_t buf[MAX_COMPUTERNAME_LENGTH + 1] = {};
        DWORD len = ARRAYSIZE(buf);
        if (GetComputerNameW(buf, &len) && len > 0)
            return std::wstring(buf, len);
        return L"Windows";
    }

    std::wstring GetTimestampStr()
    {
        SYSTEMTIME st;
        GetLocalTime(&st);
        wchar_t buf[64];
        swprintf_s(buf, L"%04d-%02d-%02d %02d:%02d",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
        return buf;
    }

    bool RegKeyExists(HKEY hRoot, const std::wstring& path)
    {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(hRoot, path.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS)
        {
            RegCloseKey(hKey);
            return true;
        }
        return false;
    }

    std::wstring ReadRegString(HKEY hRoot, const std::wstring& path,
        const std::wstring& name, const std::wstring& defVal)
    {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(hRoot, path.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS)
            return defVal;
        wchar_t buf[1024] = {};
        DWORD size = sizeof(buf), type = 0;
        LONG res = RegQueryValueExW(hKey, name.c_str(), nullptr, &type,
            reinterpret_cast<LPBYTE>(buf), &size);
        RegCloseKey(hKey);
        if (res == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ))
            return buf;
        return defVal;
    }

    int ReadRegDword(HKEY hRoot, const std::wstring& path, const std::wstring& name, int defVal)
    {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(hRoot, path.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS)
            return defVal;
        DWORD val = 0, size = sizeof(DWORD), type = 0;
        LONG res = RegQueryValueExW(hKey, name.c_str(), nullptr, &type,
            reinterpret_cast<LPBYTE>(&val), &size);
        RegCloseKey(hKey);
        if (res == ERROR_SUCCESS && type == REG_DWORD)
            return static_cast<int>(val);
        return defVal;
    }

    bool CreateRegKey(HKEY hRoot, const std::wstring& path, const std::wstring& defaultValue)
    {
        HKEY hKey = nullptr;
        DWORD disp = 0;
        if (RegCreateKeyExW(hRoot, path.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
            KEY_WRITE, nullptr, &hKey, &disp) != ERROR_SUCCESS)
            return false;
        if (!defaultValue.empty())
        {
            RegSetValueExW(hKey, nullptr, 0, REG_SZ,
                reinterpret_cast<const BYTE*>(defaultValue.c_str()),
                static_cast<DWORD>((defaultValue.size() + 1) * sizeof(wchar_t)));
        }
        RegCloseKey(hKey);
        return true;
    }

    bool SetRegString(HKEY hRoot, const std::wstring& path,
        const std::wstring& name, const std::wstring& val)
    {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(hRoot, path.c_str(), 0, KEY_WRITE, &hKey) != ERROR_SUCCESS)
            return false;
        LONG res = RegSetValueExW(hKey, name.c_str(), 0, REG_SZ,
            reinterpret_cast<const BYTE*>(val.c_str()),
            static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t)));
        RegCloseKey(hKey);
        return res == ERROR_SUCCESS;
    }

    bool SetRegDword(HKEY hRoot, const std::wstring& path, const std::wstring& name, DWORD val)
    {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(hRoot, path.c_str(), 0, KEY_WRITE, &hKey) != ERROR_SUCCESS)
            return false;
        LONG res = RegSetValueExW(hKey, name.c_str(), 0, REG_DWORD,
            reinterpret_cast<const BYTE*>(&val), sizeof(DWORD));
        RegCloseKey(hKey);
        return res == ERROR_SUCCESS;
    }

    bool DeleteRegTree(HKEY hRoot, const std::wstring& path)
    {
        LONG res = RegDeleteTreeW(hRoot, path.c_str());
        return (res == ERROR_SUCCESS || res == ERROR_FILE_NOT_FOUND);
    }

    bool ExtractEmbeddedDLL(const std::wstring& targetPath, int resourceId, DWORD& outErr)
    {
        outErr = 0;
        HMODULE hMod = GetModuleHandleW(nullptr);
        HRSRC hRes = FindResourceW(hMod, MAKEINTRESOURCEW(resourceId), RT_RCDATA);
        if (!hRes) { outErr = GetLastError(); return false; }
        HGLOBAL hData = LoadResource(hMod, hRes);
        if (!hData) { outErr = GetLastError(); return false; }
        void* pData = LockResource(hData);
        DWORD dwSize = SizeofResource(hMod, hRes);
        if (!pData || dwSize == 0) { outErr = ERROR_INVALID_DATA; return false; }

        HANDLE hFile = CreateFileW(targetPath.c_str(), GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) { outErr = GetLastError(); return false; }
        DWORD written = 0;
        BOOL ok = WriteFile(hFile, pData, dwSize, &written, nullptr);
        if (!ok) outErr = GetLastError();
        CloseHandle(hFile);
        return ok && written == dwSize;
    }

    bool ConvertAndSaveTileBitmap(const std::wstring& srcPath, const std::wstring& dstPath)
    {
        if (srcPath.empty() || !PathFileExistsW(srcPath.c_str()))
            return false;

        const int TILE_SIZE = 128;
        Gdiplus::Bitmap src(srcPath.c_str());
        if (src.GetLastStatus() != Gdiplus::Ok || src.GetWidth() == 0 || src.GetHeight() == 0)
            return false;

        UINT srcW = src.GetWidth(), srcH = src.GetHeight();
        UINT side = (srcW < srcH) ? srcW : srcH;
        INT cropX = static_cast<INT>((srcW - side) / 2);
        INT cropY = static_cast<INT>((srcH - side) / 2);

        Gdiplus::Bitmap dst(TILE_SIZE, TILE_SIZE, PixelFormat32bppARGB);
        if (dst.GetLastStatus() != Gdiplus::Ok) return false;

        Gdiplus::Graphics g(&dst);
        g.Clear(Gdiplus::Color(255, 32, 32, 32));
        g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);

        Gdiplus::ImageAttributes ia;
        ia.SetWrapMode(Gdiplus::WrapModeTileFlipXY);
        g.DrawImage(&src, Gdiplus::Rect(0, 0, TILE_SIZE, TILE_SIZE),
            cropX, cropY, static_cast<INT>(side), static_cast<INT>(side),
            Gdiplus::UnitPixel, &ia);

        Gdiplus::Rect lockRect(0, 0, TILE_SIZE, TILE_SIZE);
        Gdiplus::BitmapData bmpData = {};
        if (dst.LockBits(&lockRect, Gdiplus::ImageLockModeRead, PixelFormat32bppARGB, &bmpData) != Gdiplus::Ok)
            return false;

        CreateDirectoryW(CUSTOM_BITMAP_DIR, nullptr);
        const DWORD pixelBytes = TILE_SIZE * TILE_SIZE * 4;
        std::vector<BYTE> outPixels(pixelBytes);

        const BYTE* srcBase = static_cast<const BYTE*>(bmpData.Scan0);
        for (int y = 0; y < TILE_SIZE; ++y)
        {
            const BYTE* srcRow = srcBase + (TILE_SIZE - 1 - y) * bmpData.Stride;
            BYTE* dstRow = outPixels.data() + y * (TILE_SIZE * 4);
            for (int x = 0; x < TILE_SIZE; ++x)
            {
                dstRow[x * 4 + 0] = srcRow[x * 4 + 0];
                dstRow[x * 4 + 1] = srcRow[x * 4 + 1];
                dstRow[x * 4 + 2] = srcRow[x * 4 + 2];
                dstRow[x * 4 + 3] = 0xFF;
            }
        }
        dst.UnlockBits(&bmpData);

        BITMAPFILEHEADER bfh = {};
        bfh.bfType = 0x4D42;
        bfh.bfOffBits = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
        bfh.bfSize = bfh.bfOffBits + pixelBytes;

        BITMAPINFOHEADER bih = {};
        bih.biSize = sizeof(BITMAPINFOHEADER);
        bih.biWidth = TILE_SIZE;
        bih.biHeight = TILE_SIZE;
        bih.biPlanes = 1;
        bih.biBitCount = 32;
        bih.biCompression = BI_RGB;
        bih.biSizeImage = pixelBytes;

        HANDLE hFile = CreateFileW(dstPath.c_str(), GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return false;

        DWORD w1 = 0, w2 = 0, w3 = 0;
        BOOL ok = WriteFile(hFile, &bfh, sizeof(bfh), &w1, nullptr) &&
                  WriteFile(hFile, &bih, sizeof(bih), &w2, nullptr) &&
                  WriteFile(hFile, outPixels.data(), pixelBytes, &w3, nullptr) &&
                  w1 == sizeof(bfh) && w2 == sizeof(bih) && w3 == pixelBytes;
        CloseHandle(hFile);
        return ok;
    }

    bool CopyTextToClipboard(HWND hwnd, const std::wstring& text)
    {
        if (!OpenClipboard(hwnd)) return false;
        EmptyClipboard();
        size_t bytes = (text.size() + 1) * sizeof(wchar_t);
        HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if (!hMem) { CloseClipboard(); return false; }
        void* pMem = GlobalLock(hMem);
        if (pMem)
        {
            memcpy(pMem, text.c_str(), bytes);
            GlobalUnlock(hMem);
            SetClipboardData(CF_UNICODETEXT, hMem);
        }
        CloseClipboard();
        return pMem != nullptr;
    }

    std::wstring GetEditText(HWND hEdit)
    {
        if (!hEdit) return L"";
        int len = GetWindowTextLengthW(hEdit);
        if (len <= 0) return L"";
        std::wstring s(len + 1, L'\0');
        GetWindowTextW(hEdit, &s[0], len + 1);
        s.resize(wcslen(s.c_str()));
        return s;
    }

    std::wstring QueryW32TimeStatus()
    {
        SC_HANDLE hSCM = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!hSCM) return L"Unknown";
        SC_HANDLE hSvc = OpenServiceW(hSCM, L"w32time", SERVICE_QUERY_STATUS);
        std::wstring status = L"Not found";
        if (hSvc)
        {
            SERVICE_STATUS ss = {};
            if (QueryServiceStatus(hSvc, &ss))
            {
                switch (ss.dwCurrentState)
                {
                case SERVICE_RUNNING: status = L"Running (Synced)"; break;
                case SERVICE_STOPPED: status = L"Stopped"; break;
                case SERVICE_PAUSED:  status = L"Paused"; break;
                default: status = L"Pending/Other"; break;
                }
            }
            CloseServiceHandle(hSvc);
        }
        CloseServiceHandle(hSCM);
        return status;
    }

    std::vector<std::wstring> ReadLastLogLines(size_t maxLines)
    {
        std::vector<std::wstring> lines;
        std::ifstream f(LOG_FILE_PATH);
        if (!f.is_open()) return lines;

        std::string line;
        while (std::getline(f, line))
        {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            lines.push_back(TOTPEngine::UTF8ToWide(line));
        }
        if (lines.size() > maxLines)
            lines.erase(lines.begin(), lines.begin() + (lines.size() - maxLines));
        return lines;
    }

    std::vector<UserEntry> EnumerateUsers(const std::wstring& excludedRaw)
    {
        std::vector<UserEntry> list;
        DWORD dwLevel = 1, dwPrefMaxLen = MAX_PREFERRED_LENGTH;
        DWORD dwEntriesRead = 0, dwTotalEntries = 0, dwResumeHandle = 0;
        NET_API_STATUS nStatus;
        USER_INFO_1* pBuf = nullptr;

        do
        {
            nStatus = NetUserEnum(nullptr, dwLevel, FILTER_NORMAL_ACCOUNT,
                reinterpret_cast<LPBYTE*>(&pBuf), dwPrefMaxLen,
                &dwEntriesRead, &dwTotalEntries, &dwResumeHandle);

            if (nStatus == NERR_Success || nStatus == ERROR_MORE_DATA)
            {
                if (pBuf)
                {
                    for (DWORD i = 0; i < dwEntriesRead; ++i)
                    {
                        if (pBuf[i].usri1_flags & UF_ACCOUNTDISABLE)
                            continue;
                        UserEntry u;
                        u.username = pBuf[i].usri1_name;
                        u.sid = SecretStore::GetUserSID(u.username);
                        u.excluded = IsUserInExcludedList(excludedRaw, u.username);
                        if (!u.sid.empty())
                        {
                            u.enrolled = SecretStore::IsEnrolled(u.sid);
                            u.backupCount = SecretStore::GetBackupCodeCount(u.sid);
                        }
                        list.push_back(std::move(u));
                    }
                }
            }
            if (pBuf) { NetApiBufferFree(pBuf); pBuf = nullptr; }
        } while (nStatus == ERROR_MORE_DATA);

        std::sort(list.begin(), list.end(), [](const UserEntry& a, const UserEntry& b) {
            if (a.enrolled != b.enrolled) return a.enrolled > b.enrolled;
            return _wcsicmp(a.username.c_str(), b.username.c_str()) < 0;
        });
        return list;
    }

    // -----------------------------------------------------------------------
    // Main Unified Application
    // -----------------------------------------------------------------------
    class ManagerApp
    {
    public:
        HWND hwnd = nullptr;
        HWND hEditIssuer = nullptr;
        HWND hEditLoginText = nullptr;
        HWND hEditLblUser = nullptr;
        HWND hEditLblPass = nullptr;
        HWND hEditLblOtp = nullptr;
        HWND hEditVerifyOtp = nullptr;
        HWND hEditDiagPass = nullptr;
        HWND hEditDiagOtp = nullptr;
        HFONT hEditFont = nullptr;
        HBRUSH hEditBgBrush = nullptr;

        float dpiScale = 1.0f;
        int activeTab = TAB_SETUP;

        // Theme (0 = Auto, 1 = Dark, 2 = Light)
        int themeMode = 0;
        ThemePalette pal = MakeDarkPalette();

        // Installation & Configuration
        bool isInstalled = false;
        bool filterInstalled = false;
        bool removeSecretsOnUninstall = false;
        std::wstring cfgIssuer = L"Windows";
        std::wstring cfgLoginText = L"TOTP Login";
        std::wstring cfgUserText = L"";
        std::wstring cfgPassText = L"";
        std::wstring cfgOtpText = L"";
        std::wstring cfgExcluded = L"";
        std::wstring cfgBitmapPath = L"";
        int cfgDigits = 6;
        int cfgPeriod = 30;
        int cfgWindow = 1;
        bool cfgRequireUnlock = true;
        bool cfgRdpOnly = false;
        bool cfgVerifyPwFirst = true;
        bool cfgNoDefault = false;
        bool cfgLogging = false;

        // Picture preview
        std::unique_ptr<Gdiplus::Bitmap> previewBmp;
        bool previewIsCustom = false;

        // Users
        std::vector<UserEntry> users;
        int enrollUserIdx = 0; // -1 for All Users
        int backupUserIdx = 0;
        int diagUserIdx = 0;

        // Enrollment live state
        std::vector<std::vector<bool>> qrMatrix;
        std::wstring enrollBase32;
        std::vector<uint8_t> enrollSecret;
        std::wstring enrollTargetLabel;
        int verifyState = 0;

        // Backup codes state
        int backupGenCount = 10;
        std::vector<std::wstring> visibleBackupCodes;

        // Diagnostics state
        bool regHardened = false;
        std::wstring w32TimeStatus = L"Unknown";
        std::wstring diagDryRunResult;
        bool diagDryRunOk = false;
        bool diagDryRunRan = false;
        std::vector<std::wstring> logLines;

        // Footer status
        std::wstring statusText;
        bool statusSuccess = false;
        bool statusError = false;

        // Interaction
        int hotId = HIT_NONE;
        int pressedId = HIT_NONE;
        bool trackingMouse = false;
        std::vector<HitRect> hitRects;

        float S(float v) const { return v * dpiScale; }
        int SI(float v) const { return static_cast<int>(v * dpiScale + 0.5f); }

        void ApplyTheme()
        {
            bool useDark = (themeMode == 1) || (themeMode == 0 && IsWindowsDarkModePreferred());
            pal = useDark ? MakeDarkPalette() : MakeLightPalette();

            if (hwnd)
            {
                BOOL dwmDark = useDark ? TRUE : FALSE;
                DwmSetWindowAttribute(hwnd, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dwmDark, sizeof(dwmDark));
            }
            if (hEditBgBrush) DeleteObject(hEditBgBrush);
            hEditBgBrush = CreateSolidBrush(pal.inputRgb);
            if (hwnd)
            {
                for (HWND h : { hEditIssuer, hEditLoginText, hEditLblUser, hEditLblPass,
                                hEditLblOtp, hEditVerifyOtp, hEditDiagPass, hEditDiagOtp })
                {
                    if (h) InvalidateRect(h, nullptr, TRUE);
                }
                InvalidateRect(hwnd, nullptr, FALSE);
            }
        }

        void ClearSensitiveMemory()
        {
            if (!enrollSecret.empty())
            {
                SecureZeroMemory(enrollSecret.data(), enrollSecret.size());
                enrollSecret.clear();
            }
            if (!enrollBase32.empty())
            {
                SecureZeroMemory(&enrollBase32[0], enrollBase32.size() * sizeof(wchar_t));
                enrollBase32.clear();
            }
            qrMatrix.clear();
            ClearVisibleBackupCodes();
        }

        void ClearVisibleBackupCodes()
        {
            for (auto& c : visibleBackupCodes)
                if (!c.empty()) SecureZeroMemory(&c[0], c.size() * sizeof(wchar_t));
            visibleBackupCodes.clear();
        }

        void SetStatus(const std::wstring& msg, bool success = true, bool error = false)
        {
            statusText = msg;
            statusSuccess = success;
            statusError = error;
            if (hwnd) InvalidateRect(hwnd, nullptr, FALSE);
        }

        void RefreshDiagnostics()
        {
            regHardened = SecretStore::IsRegistryHardened();
            w32TimeStatus = QueryW32TimeStatus();
            logLines = ReadLastLogLines(10);
        }

        void LoadStateFromSystem()
        {
            std::wstring sys32 = GetSystem32Path();
            isInstalled = PathFileExistsW((sys32 + L"\\" + DLL_FILENAME).c_str()) &&
                          RegKeyExists(HKEY_LOCAL_MACHINE, REG_CP_PATH);
            filterInstalled = PathFileExistsW((sys32 + L"\\" + FILTER_DLL_FILENAME).c_str()) &&
                              RegKeyExists(HKEY_LOCAL_MACHINE, REG_FILTER_PATH);

            cfgIssuer        = ReadRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"issuer_name", L"Windows");
            cfgLoginText     = ReadRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"login_text", L"TOTP Login");
            cfgUserText      = ReadRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"username_text", L"");
            cfgPassText      = ReadRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"password_text", L"");
            cfgOtpText       = ReadRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"otp_text", L"");
            cfgExcluded      = ReadRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"excluded_account", L"");
            cfgBitmapPath    = ReadRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"v1_bitmap_path", L"");
            cfgDigits        = ReadRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"totp_digits", 6);
            cfgPeriod        = ReadRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"totp_period", 30);
            cfgWindow        = ReadRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"totp_window", 1);
            cfgRequireUnlock = ReadRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"require_on_unlock", 1) != 0;
            cfgRdpOnly       = ReadRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"rdp_only", 0) != 0;
            cfgVerifyPwFirst = ReadRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"verify_password_first", 1) != 0;
            cfgNoDefault     = ReadRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"no_default", 0) != 0;
            cfgLogging       = ReadRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"release_log", 0) != 0;

            if (cfgIssuer.empty()) cfgIssuer = L"Windows";
            if (cfgLoginText.empty()) cfgLoginText = L"TOTP Login";
            if (cfgDigits != 6 && cfgDigits != 8) cfgDigits = 6;
            if (cfgPeriod != 15 && cfgPeriod != 30 && cfgPeriod != 60) cfgPeriod = 30;
            if (cfgWindow < 0 || cfgWindow > 2) cfgWindow = 1;

            if (hEditIssuer) SetWindowTextW(hEditIssuer, cfgIssuer.c_str());
            if (hEditLoginText) SetWindowTextW(hEditLoginText, cfgLoginText.c_str());
            if (hEditLblUser) SetWindowTextW(hEditLblUser, cfgUserText.c_str());
            if (hEditLblPass) SetWindowTextW(hEditLblPass, cfgPassText.c_str());
            if (hEditLblOtp) SetWindowTextW(hEditLblOtp, cfgOtpText.c_str());

            RefreshUsers();
            ReloadPreviewBitmap();
            RefreshDiagnostics();
        }

        void RefreshUsers(const std::wstring& keepEnroll = L"", const std::wstring& keepBackup = L"")
        {
            std::wstring prevEnroll = keepEnroll;
            if (prevEnroll.empty() && enrollUserIdx >= 0 && enrollUserIdx < static_cast<int>(users.size()))
                prevEnroll = users[enrollUserIdx].username;

            std::wstring prevBackup = keepBackup;
            if (prevBackup.empty() && backupUserIdx >= 0 && backupUserIdx < static_cast<int>(users.size()))
                prevBackup = users[backupUserIdx].username;

            std::wstring prevDiag;
            if (diagUserIdx >= 0 && diagUserIdx < static_cast<int>(users.size()))
                prevDiag = users[diagUserIdx].username;

            bool wasAllUsers = (enrollUserIdx == -1 && !users.empty());
            users = EnumerateUsers(cfgExcluded);

            if (wasAllUsers) enrollUserIdx = -1;
            else
            {
                enrollUserIdx = 0;
                for (size_t i = 0; i < users.size(); ++i)
                    if (_wcsicmp(users[i].username.c_str(), prevEnroll.c_str()) == 0)
                        { enrollUserIdx = static_cast<int>(i); break; }
            }

            backupUserIdx = 0;
            for (size_t i = 0; i < users.size(); ++i)
                if (_wcsicmp(users[i].username.c_str(), prevBackup.c_str()) == 0)
                    { backupUserIdx = static_cast<int>(i); break; }

            diagUserIdx = 0;
            for (size_t i = 0; i < users.size(); ++i)
                if (_wcsicmp(users[i].username.c_str(), prevDiag.c_str()) == 0)
                    { diagUserIdx = static_cast<int>(i); break; }
        }

        void ReloadPreviewBitmap()
        {
            previewBmp.reset();
            previewIsCustom = false;

            if (!cfgBitmapPath.empty() && PathFileExistsW(cfgBitmapPath.c_str()))
            {
                std::ifstream f(cfgBitmapPath, std::ios::binary | std::ios::ate);
                if (f.is_open())
                {
                    auto sz = f.tellg();
                    if (sz > 0)
                    {
                        f.seekg(0);
                        HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, static_cast<SIZE_T>(sz));
                        if (hMem)
                        {
                            void* p = GlobalLock(hMem);
                            f.read(static_cast<char*>(p), sz);
                            GlobalUnlock(hMem);
                            IStream* pStream = nullptr;
                            if (SUCCEEDED(CreateStreamOnHGlobal(hMem, TRUE, &pStream)))
                            {
                                auto bmp = std::make_unique<Gdiplus::Bitmap>(pStream);
                                pStream->Release();
                                if (bmp->GetLastStatus() == Gdiplus::Ok)
                                {
                                    previewBmp = std::move(bmp);
                                    previewIsCustom = true;
                                    return;
                                }
                            }
                            else GlobalFree(hMem);
                        }
                    }
                }
            }

            HBITMAP hDef = LoadBitmapW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDB_DEFAULT_TILE));
            if (hDef)
            {
                auto bmp = std::unique_ptr<Gdiplus::Bitmap>(Gdiplus::Bitmap::FromHBITMAP(hDef, nullptr));
                DeleteObject(hDef);
                if (bmp && bmp->GetLastStatus() == Gdiplus::Ok)
                    previewBmp = std::move(bmp);
            }
        }

        void UpdateEditControls()
        {
            if (!hwnd) return;
            if (hEditFont) DeleteObject(hEditFont);
            hEditFont = CreateFontW(
                -SI(13.0f), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");

            const float cx = S(SIDEBAR_W + 24);
            const float cw = S(BASE_W - SIDEBAR_W - 48);

            // Setup tab edits (inside cfgCard at y=186)
            const float cfgY = S(186);
            const float colW = (cw - S(46)) / 2.0f;
            const float lblW = (cw - S(56)) / 3.0f;
            bool showSetup = (activeTab == TAB_SETUP);

            auto placeEdit = [&](HWND h, float x, float y, float w, bool show)
            {
                if (!h) return;
                SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(hEditFont), TRUE);
                MoveWindow(h, static_cast<int>(x), static_cast<int>(y),
                    static_cast<int>(w), SI(20), TRUE);
                ShowWindow(h, show ? SW_SHOW : SW_HIDE);
            };

            placeEdit(hEditIssuer,    cx + S(24), cfgY + S(39), colW - S(16), showSetup);
            placeEdit(hEditLoginText, cx + S(24) + colW + S(14), cfgY + S(39), colW - S(16), showSetup);
            placeEdit(hEditLblUser,   cx + S(24), cfgY + S(103), lblW - S(16), showSetup);
            placeEdit(hEditLblPass,   cx + S(24) + lblW + S(12), cfgY + S(103), lblW - S(16), showSetup);
            placeEdit(hEditLblOtp,    cx + S(24) + (lblW + S(12)) * 2.0f, cfgY + S(103), lblW - S(16), showSetup);

            // Enrollment tab verify OTP edit
            bool showEnrollOtp = (activeTab == TAB_ENROLL && !qrMatrix.empty());
            placeEdit(hEditVerifyOtp, cx + S(286), S(444), S(148), showEnrollOtp);

            // Diagnostics tab dry-run edits (card y=230, row y=266)
            bool showDiag = (activeTab == TAB_DIAG);
            placeEdit(hEditDiagPass, cx + S(209), S(273), S(159), showDiag);
            placeEdit(hEditDiagOtp,  cx + S(394), S(273), S(114), showDiag);
        }

        void SyncConfigFromEdits()
        {
            if (hEditIssuer)
            {
                std::wstring v = TrimWS(GetEditText(hEditIssuer));
                if (!v.empty()) cfgIssuer = v;
            }
            if (hEditLoginText)
            {
                std::wstring v = TrimWS(GetEditText(hEditLoginText));
                if (!v.empty()) cfgLoginText = v;
            }
            if (hEditLblUser) cfgUserText = TrimWS(GetEditText(hEditLblUser));
            if (hEditLblPass) cfgPassText = TrimWS(GetEditText(hEditLblPass));
            if (hEditLblOtp)  cfgOtpText  = TrimWS(GetEditText(hEditLblOtp));
        }

        void SwitchTab(int tab)
        {
            if (tab == activeTab) return;
            SyncConfigFromEdits();
            activeTab = tab;
            hotId = HIT_NONE;
            pressedId = HIT_NONE;
            if (tab == TAB_DIAG) RefreshDiagnostics();
            UpdateEditControls();
            InvalidateRect(hwnd, nullptr, FALSE);
        }

        // -------------------------------------------------------------------
        // Actions
        // -------------------------------------------------------------------
        bool WriteConfigToRegistry()
        {
            SyncConfigFromEdits();
            if (!RegKeyExists(HKEY_LOCAL_MACHINE, REG_CLSID_PATH))
                CreateRegKey(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, PROVIDER_NAME);

            bool ok = true;
            ok &= SetRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"issuer_name", cfgIssuer);
            ok &= SetRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"login_text", cfgLoginText);
            ok &= SetRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"username_text", cfgUserText);
            ok &= SetRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"password_text", cfgPassText);
            ok &= SetRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"otp_text", cfgOtpText);
            ok &= SetRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"excluded_account", cfgExcluded);
            ok &= SetRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"totp_digits", static_cast<DWORD>(cfgDigits));
            ok &= SetRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"totp_period", static_cast<DWORD>(cfgPeriod));
            ok &= SetRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"totp_window", static_cast<DWORD>(cfgWindow));
            ok &= SetRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"require_on_unlock", cfgRequireUnlock ? 1 : 0);
            ok &= SetRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"rdp_only", cfgRdpOnly ? 1 : 0);
            ok &= SetRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"verify_password_first", cfgVerifyPwFirst ? 1 : 0);
            ok &= SetRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"no_default", cfgNoDefault ? 1 : 0);
            ok &= SetRegDword(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"release_log", cfgLogging ? 1 : 0);
            return ok;
        }

        void OnInstallOrUpdate()
        {
            SyncConfigFromEdits();
            std::wstring sys32 = GetSystem32Path();
            std::wstring provPath = sys32 + L"\\" + DLL_FILENAME;
            std::wstring filtPath = sys32 + L"\\" + FILTER_DLL_FILENAME;

            DWORD err = 0;
            if (!ExtractEmbeddedDLL(provPath, IDR_CREDENTIAL_PROVIDER_DLL, err))
            {
                SetStatus(L"Failed to write Provider DLL (Error " + std::to_wstring(err) +
                    L"). If locked by LogonUI, reboot and retry.", false, true);
                return;
            }
            if (!ExtractEmbeddedDLL(filtPath, IDR_CREDENTIAL_PROVIDER_FILTER, err))
            {
                SetStatus(L"Failed to write Filter DLL (Error " + std::to_wstring(err) + L").", false, true);
                return;
            }

            bool ok = true;
            ok &= CreateRegKey(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, PROVIDER_NAME);
            ok &= CreateRegKey(HKEY_LOCAL_MACHINE, REG_INPROC_PATH, provPath);
            ok &= SetRegString(HKEY_LOCAL_MACHINE, REG_INPROC_PATH, L"ThreadingModel", L"Apartment");

            ok &= CreateRegKey(HKEY_LOCAL_MACHINE, REG_FILTER_CLSID, FILTER_NAME);
            ok &= CreateRegKey(HKEY_LOCAL_MACHINE, REG_FILTER_INPROC, filtPath);
            ok &= SetRegString(HKEY_LOCAL_MACHINE, REG_FILTER_INPROC, L"ThreadingModel", L"Apartment");

            ok &= CreateRegKey(HKEY_LOCAL_MACHINE, REG_CP_PATH, PROVIDER_NAME);
            ok &= CreateRegKey(HKEY_LOCAL_MACHINE, REG_FILTER_PATH, FILTER_NAME);
            ok &= WriteConfigToRegistry();

            SecretStore::HardenRegistrySecurity();
            LoadStateFromSystem();
            if (ok)
                SetStatus(L"Installed & registry hardened. Sign out or lock to activate.", true, false);
            else
                SetStatus(L"Installation completed with registry errors.", false, true);
        }

        void OnUninstall()
        {
            std::wstring msg = L"Remove TOTP Credential Provider and restore standard Windows login?";
            if (removeSecretsOnUninstall)
                msg += L"\n\nWARNING: All stored user TOTP secrets and backup codes will also be deleted.";
            if (MessageBoxW(hwnd, msg.c_str(), L"Uninstall TOTP Credential Provider",
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
                return;

            DeleteRegTree(HKEY_LOCAL_MACHINE, REG_CP_PATH);
            DeleteRegTree(HKEY_LOCAL_MACHINE, REG_FILTER_PATH);
            DeleteRegTree(HKEY_LOCAL_MACHINE, REG_CLSID_PATH);
            DeleteRegTree(HKEY_LOCAL_MACHINE, REG_FILTER_CLSID);

            std::wstring sys32 = GetSystem32Path();
            bool scheduled = false;
            for (const wchar_t* dll : { DLL_FILENAME, FILTER_DLL_FILENAME })
            {
                std::wstring p = sys32 + L"\\" + dll;
                if (PathFileExistsW(p.c_str()) && !DeleteFileW(p.c_str()))
                {
                    MoveFileExW(p.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
                    scheduled = true;
                }
            }

            if (removeSecretsOnUninstall)
                DeleteRegTree(HKEY_LOCAL_MACHINE, REG_SECRETS_PATH);

            if (PathFileExistsW(CUSTOM_BITMAP_PATH))
            {
                DeleteFileW(CUSTOM_BITMAP_PATH);
                RemoveDirectoryW(CUSTOM_BITMAP_DIR);
            }
            if (PathFileExistsW(LOG_FILE_PATH))
                DeleteFileW(LOG_FILE_PATH);

            ClearSensitiveMemory();
            LoadStateFromSystem();
            SetStatus(scheduled
                ? L"Uninstalled! Locked DLLs scheduled for deletion on next restart."
                : L"Uninstalled cleanly. Standard Windows login restored.", true, false);
        }

        void OnSaveSettings()
        {
            if (WriteConfigToRegistry())
            {
                RefreshUsers();
                SetStatus(L"All settings saved to registry.", true, false);
            }
            else
            {
                SetStatus(L"Failed to save settings (install provider first).", false, true);
            }
        }

        void OnPickExcludedMenu(const Gdiplus::RectF& anchor)
        {
            HMENU hMenu = CreatePopupMenu();
            AppendMenuW(hMenu, MF_STRING | (cfgExcluded.empty() ? MF_CHECKED : 0),
                1000, L"Clear All (Require TOTP for everyone)");
            AppendMenuW(hMenu, MF_SEPARATOR, 0, nullptr);
            for (size_t i = 0; i < users.size(); ++i)
            {
                bool sel = IsUserInExcludedList(cfgExcluded, users[i].username);
                AppendMenuW(hMenu, MF_STRING | (sel ? MF_CHECKED : 0),
                    1001 + static_cast<UINT>(i), users[i].username.c_str());
            }
            POINT pt = { static_cast<LONG>(anchor.X), static_cast<LONG>(anchor.Y + anchor.Height + S(4)) };
            ClientToScreen(hwnd, &pt);
            UINT cmd = TrackPopupMenuEx(hMenu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN,
                pt.x, pt.y, hwnd, nullptr);
            DestroyMenu(hMenu);

            if (cmd == 1000)
            {
                cfgExcluded.clear();
                RefreshUsers();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            else if (cmd >= 1001 && cmd <= 1000 + users.size())
            {
                cfgExcluded = ToggleUserInExcludedList(cfgExcluded, users[cmd - 1001].username);
                RefreshUsers();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
        }

        void OnPickPicture()
        {
            wchar_t fileBuf[MAX_PATH] = {};
            OPENFILENAMEW ofn = {};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd;
            ofn.lpstrFilter =
                L"Image Files (*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.tif;*.tiff)\0"
                L"*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.tif;*.tiff\0"
                L"All Files (*.*)\0*.*\0";
            ofn.lpstrFile = fileBuf;
            ofn.nMaxFile = ARRAYSIZE(fileBuf);
            ofn.lpstrTitle = L"Select Login Tile Picture";
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

            if (!GetOpenFileNameW(&ofn)) return;

            if (!ConvertAndSaveTileBitmap(fileBuf, CUSTOM_BITMAP_PATH))
            {
                SetStatus(L"Could not decode or convert the selected image.", false, true);
                return;
            }

            if (!RegKeyExists(HKEY_LOCAL_MACHINE, REG_CLSID_PATH))
                CreateRegKey(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, PROVIDER_NAME);
            SetRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"v1_bitmap_path", CUSTOM_BITMAP_PATH);
            cfgBitmapPath = CUSTOM_BITMAP_PATH;
            ReloadPreviewBitmap();
            SetStatus(L"Custom login tile picture updated (128x128 BMP saved to ProgramData).", true, false);
        }

        void OnResetPicture()
        {
            if (RegKeyExists(HKEY_LOCAL_MACHINE, REG_CLSID_PATH))
                SetRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"v1_bitmap_path", L"");
            if (PathFileExistsW(CUSTOM_BITMAP_PATH))
            {
                DeleteFileW(CUSTOM_BITMAP_PATH);
                RemoveDirectoryW(CUSTOM_BITMAP_DIR);
            }
            cfgBitmapPath.clear();
            ReloadPreviewBitmap();
            SetStatus(L"Reset login tile picture to default.", true, false);
        }

        void OnHardenRegistry()
        {
            HRESULT hr = SecretStore::HardenRegistrySecurity();
            RefreshDiagnostics();
            if (SUCCEEDED(hr))
                SetStatus(L"Registry ACLs hardened: only SYSTEM and Administrators can read secrets.", true, false);
            else
                SetStatus(L"Failed to harden registry ACLs.", false, true);
        }

        void OnEnrollUserMenu(const Gdiplus::RectF& anchor)
        {
            HMENU hMenu = CreatePopupMenu();
            AppendMenuW(hMenu, MF_STRING | (enrollUserIdx == -1 ? MF_CHECKED : 0),
                1000, L"All Users (Shared TOTP Secret)");
            AppendMenuW(hMenu, MF_SEPARATOR, 0, nullptr);
            for (size_t i = 0; i < users.size(); ++i)
            {
                std::wstring label = users[i].username +
                    (users[i].enrolled ? L"   [Enrolled]" : L"   [Not Enrolled]");
                AppendMenuW(hMenu, MF_STRING | (static_cast<int>(i) == enrollUserIdx ? MF_CHECKED : 0),
                    1001 + static_cast<UINT>(i), label.c_str());
            }
            POINT pt = { static_cast<LONG>(anchor.X), static_cast<LONG>(anchor.Y + anchor.Height + S(4)) };
            ClientToScreen(hwnd, &pt);
            UINT cmd = TrackPopupMenuEx(hMenu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN,
                pt.x, pt.y, hwnd, nullptr);
            DestroyMenu(hMenu);
            if (cmd == 1000)
            {
                enrollUserIdx = -1; ClearSensitiveMemory(); verifyState = 0;
                UpdateEditControls(); InvalidateRect(hwnd, nullptr, FALSE);
            }
            else if (cmd >= 1001 && cmd <= 1000 + users.size())
            {
                enrollUserIdx = static_cast<int>(cmd - 1001); ClearSensitiveMemory(); verifyState = 0;
                UpdateEditControls(); InvalidateRect(hwnd, nullptr, FALSE);
            }
        }

        void OnEnrollGenerate()
        {
            SyncConfigFromEdits();
            std::vector<UserEntry> targets;
            if (enrollUserIdx == -1) { targets = users; enrollTargetLabel = L"AllUsers"; }
            else if (enrollUserIdx >= 0 && enrollUserIdx < static_cast<int>(users.size()))
            {
                targets.push_back(users[enrollUserIdx]);
                enrollTargetLabel = users[enrollUserIdx].username;
            }
            if (targets.empty()) { SetStatus(L"No Windows account selected.", false, true); return; }

            bool anyEnrolled = false;
            for (const auto& t : targets) if (t.enrolled) anyEnrolled = true;
            if (anyEnrolled)
            {
                std::wstring msg = (enrollUserIdx == -1)
                    ? L"One or more users are already enrolled. Replace existing TOTP secrets for all listed accounts?"
                    : (L"User \"" + targets[0].username + L"\" is already enrolled.\n\nReplace their existing TOTP secret with a new QR code?");
                if (MessageBoxW(hwnd, msg.c_str(), L"Replace TOTP Secret",
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
                    return;
            }

            std::vector<uint8_t> secret = TOTPEngine::GenerateSecret(20);
            std::string base32 = TOTPEngine::Base32Encode(secret);
            std::string uri = TOTPEngine::BuildOTPAuthURI(
                base32,
                TOTPEngine::WideToUTF8(enrollTargetLabel),
                TOTPEngine::WideToUTF8(cfgIssuer),
                cfgDigits, cfgPeriod);

            int enrolledCount = 0;
            for (const auto& t : targets)
            {
                if (!t.sid.empty() && SUCCEEDED(SecretStore::StoreSecret(t.sid, secret)) &&
                    SUCCEEDED(SecretStore::MarkEnrolled(t.sid)))
                    enrolledCount++;
            }
            if (enrolledCount == 0)
            {
                SecureZeroMemory(secret.data(), secret.size());
                SetStatus(L"Failed to store TOTP secret in registry.", false, true);
                return;
            }

            enrollSecret = std::move(secret);
            enrollBase32 = TOTPEngine::UTF8ToWide(base32);
            qrMatrix = QRCode::GenerateMatrix(uri);
            verifyState = 0;
            if (hEditVerifyOtp) SetWindowTextW(hEditVerifyOtp, L"");

            RefreshUsers();
            RefreshDiagnostics();
            UpdateEditControls();
            SetStatus(L"Enrolled " + std::to_wstring(enrolledCount) +
                L" account(s). Scan the QR code and verify a code before locking!", true, false);
        }

        void OnEnrollVerifyCode()
        {
            if (enrollSecret.empty() || !hEditVerifyOtp) return;
            std::string codeUtf8 = TOTPEngine::WideToUTF8(GetEditText(hEditVerifyOtp));
            codeUtf8.erase(std::remove(codeUtf8.begin(), codeUtf8.end(), ' '), codeUtf8.end());

            bool ok = TOTPEngine::ValidateCode(enrollSecret, codeUtf8, cfgDigits, cfgPeriod, cfgWindow);
            verifyState = ok ? 1 : -1;
            if (ok)
                SetStatus(L"Code verified! Your authenticator app is synced and ready for Windows login.", true, false);
            else
                SetStatus(L"Code did not match. Check system clock / app sync and try again.", false, true);
        }

        void OnEnrollReset()
        {
            if (enrollUserIdx < 0 || enrollUserIdx >= static_cast<int>(users.size())) return;
            const auto& u = users[enrollUserIdx];
            if (!u.enrolled) return;

            std::wstring msg = L"Remove TOTP secret (and backup codes) for \"" + u.username + L"\"?";
            if (MessageBoxW(hwnd, msg.c_str(), L"Remove TOTP Enrollment",
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
                return;

            std::wstring uname = u.username;
            if (SUCCEEDED(SecretStore::DeleteSecret(u.sid)))
            {
                ClearSensitiveMemory();
                verifyState = 0;
                RefreshUsers(uname);
                UpdateEditControls();
                SetStatus(L"Removed TOTP enrollment for " + uname + L".", true, false);
            }
            else SetStatus(L"Failed to remove TOTP secret for " + uname + L".", false, true);
        }

        void OnBackupUserMenu(const Gdiplus::RectF& anchor)
        {
            if (users.empty()) return;
            HMENU hMenu = CreatePopupMenu();
            for (size_t i = 0; i < users.size(); ++i)
            {
                std::wstring label = users[i].username +
                    (users[i].enrolled ? L"   [TOTP Enrolled" : L"   [Not Enrolled") +
                    (users[i].backupCount > 0
                        ? (L", " + std::to_wstring(users[i].backupCount) + L" backup]")
                        : L"]");
                AppendMenuW(hMenu, MF_STRING | (static_cast<int>(i) == backupUserIdx ? MF_CHECKED : 0),
                    1000 + static_cast<UINT>(i), label.c_str());
            }
            POINT pt = { static_cast<LONG>(anchor.X), static_cast<LONG>(anchor.Y + anchor.Height + S(4)) };
            ClientToScreen(hwnd, &pt);
            UINT cmd = TrackPopupMenuEx(hMenu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN,
                pt.x, pt.y, hwnd, nullptr);
            DestroyMenu(hMenu);
            if (cmd >= 1000 && cmd < 1000 + users.size())
            {
                int ni = static_cast<int>(cmd - 1000);
                if (ni != backupUserIdx) { ClearVisibleBackupCodes(); backupUserIdx = ni; InvalidateRect(hwnd, nullptr, FALSE); }
            }
        }

        const UserEntry* CurrentBackupUser() const
        {
            if (backupUserIdx >= 0 && backupUserIdx < static_cast<int>(users.size()))
                return &users[backupUserIdx];
            return nullptr;
        }

        std::wstring FormatBackupCodesText() const
        {
            const UserEntry* u = CurrentBackupUser();
            std::wostringstream oss;
            oss << L"TOTP Credential Provider — Single-Use Backup Codes\r\n";
            oss << L"==================================================\r\n";
            oss << L"Computer:  " << GetComputerNameStr() << L"\r\n";
            if (u) oss << L"Account:   " << u->username << L"\r\n";
            oss << L"Generated: " << GetTimestampStr() << L"\r\n\r\n";
            oss << L"Each code works ONCE in the One-Time Password box at Windows login.\r\n\r\n";
            for (size_t i = 0; i < visibleBackupCodes.size(); ++i)
                oss << L"  " << std::setw(2) << std::setfill(L'0') << (i + 1)
                    << L".  " << visibleBackupCodes[i] << L"\r\n";
            return oss.str();
        }

        void OnBackupGenerate()
        {
            const UserEntry* u = CurrentBackupUser();
            if (!u || u->sid.empty()) return;

            if (u->backupCount > 0)
            {
                std::wstring msg = L"Account \"" + u->username + L"\" already has " +
                    std::to_wstring(u->backupCount) + L" active backup code(s).\n\n"
                    L"Generating new codes will invalidate all previous backup codes. Continue?";
                if (MessageBoxW(hwnd, msg.c_str(), L"Replace Backup Codes",
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
                    return;
            }

            std::vector<std::string> raw = SecretStore::GenerateBackupCodes(backupGenCount);
            if (raw.empty() || FAILED(SecretStore::StoreBackupCodes(u->sid, raw)))
            {
                for (auto& c : raw) SecureZeroMemory(&c[0], c.size());
                SetStatus(L"Failed to generate or save backup codes.", false, true);
                return;
            }

            ClearVisibleBackupCodes();
            for (auto& c : raw)
            {
                visibleBackupCodes.push_back(TOTPEngine::UTF8ToWide(c));
                SecureZeroMemory(&c[0], c.size());
            }
            std::wstring uname = u->username;
            RefreshUsers(L"", uname);
            RefreshDiagnostics();
            SetStatus(L"Generated and saved " + std::to_wstring(visibleBackupCodes.size()) +
                L" single-use backup codes for " + uname + L".", true, false);
        }

        void OnBackupSaveFile()
        {
            if (visibleBackupCodes.empty()) return;
            const UserEntry* u = CurrentBackupUser();
            std::wstring defName = L"TOTP-BackupCodes-" + (u ? u->username : L"User") + L".txt";
            wchar_t buf[MAX_PATH] = {};
            wcsncpy_s(buf, defName.c_str(), _TRUNCATE);

            OPENFILENAMEW ofn = {};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd;
            ofn.lpstrFilter = L"Text Files (*.txt)\0*.txt\0All Files (*.*)\0*.*\0";
            ofn.lpstrDefExt = L"txt";
            ofn.lpstrFile = buf;
            ofn.nMaxFile = ARRAYSIZE(buf);
            ofn.lpstrTitle = L"Save Backup Codes";
            ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

            if (!GetSaveFileNameW(&ofn)) return;
            std::string utf8 = TOTPEngine::WideToUTF8(FormatBackupCodesText());
            std::ofstream f(buf, std::ios::binary | std::ios::trunc);
            if (f.is_open())
            {
                f.write(utf8.data(), static_cast<std::streamsize>(utf8.size()));
                f.close();
                SetStatus(L"Saved backup codes to " + std::wstring(buf), true, false);
            }
            else SetStatus(L"Failed to write file.", false, true);
        }

        void OnBackupClear()
        {
            const UserEntry* u = CurrentBackupUser();
            if (!u || u->sid.empty() || u->backupCount == 0) return;
            std::wstring msg = L"Remove all " + std::to_wstring(u->backupCount) +
                L" backup code(s) for \"" + u->username + L"\"?\nTOTP authenticator login remains unaffected.";
            if (MessageBoxW(hwnd, msg.c_str(), L"Clear Backup Codes",
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
                return;

            std::wstring uname = u->username;
            if (SUCCEEDED(SecretStore::ClearBackupCodes(u->sid)))
            {
                ClearVisibleBackupCodes();
                RefreshUsers(L"", uname);
                SetStatus(L"Cleared backup codes for " + uname + L".", true, false);
            }
        }

        void OnDiagUserMenu(const Gdiplus::RectF& anchor)
        {
            if (users.empty()) return;
            HMENU hMenu = CreatePopupMenu();
            for (size_t i = 0; i < users.size(); ++i)
            {
                AppendMenuW(hMenu, MF_STRING | (static_cast<int>(i) == diagUserIdx ? MF_CHECKED : 0),
                    1000 + static_cast<UINT>(i), users[i].username.c_str());
            }
            POINT pt = { static_cast<LONG>(anchor.X), static_cast<LONG>(anchor.Y + anchor.Height + S(4)) };
            ClientToScreen(hwnd, &pt);
            UINT cmd = TrackPopupMenuEx(hMenu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN,
                pt.x, pt.y, hwnd, nullptr);
            DestroyMenu(hMenu);
            if (cmd >= 1000 && cmd < 1000 + users.size())
            {
                diagUserIdx = static_cast<int>(cmd - 1000);
                diagDryRunRan = false;
                diagDryRunResult.clear();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
        }

        void OnDiagTestLogin()
        {
            if (diagUserIdx < 0 || diagUserIdx >= static_cast<int>(users.size())) return;
            const auto& u = users[diagUserIdx];
            std::wstring pw = GetEditText(hEditDiagPass);
            std::wstring otp = TrimWS(GetEditText(hEditDiagOtp));

            // 1. Test Windows password via LogonUserW against local machine
            std::wstring comp = GetComputerNameStr();
            HANDLE hTok = nullptr;
            BOOL pwOk = LogonUserW(u.username.c_str(), comp.c_str(), pw.c_str(),
                LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, &hTok);
            DWORD pwErr = pwOk ? 0 : GetLastError();
            if (!pwOk && pwErr == ERROR_LOGON_TYPE_NOT_GRANTED)
            {
                pwOk = LogonUserW(u.username.c_str(), comp.c_str(), pw.c_str(),
                    LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &hTok);
                pwErr = pwOk ? 0 : GetLastError();
            }
            if (hTok) CloseHandle(hTok);

            if (!pw.empty()) SecureZeroMemory(&pw[0], pw.size() * sizeof(wchar_t));
            if (hEditDiagPass) SetWindowTextW(hEditDiagPass, L"");

            // 2. Test TOTP (read-only against stored secret)
            bool totpOk = false;
            std::wstring totpMsg;
            if (u.excluded)
            {
                totpOk = true;
                totpMsg = L"Excluded (2FA bypassed)";
            }
            else if (!u.enrolled)
            {
                totpOk = false;
                totpMsg = L"Not enrolled (will block login)";
            }
            else if (otp.empty())
            {
                totpOk = false;
                totpMsg = L"No OTP entered";
            }
            else
            {
                std::vector<uint8_t> sec = SecretStore::GetSecret(u.sid);
                std::string otpUtf8 = TOTPEngine::WideToUTF8(otp);
                totpOk = !sec.empty() && TOTPEngine::ValidateCode(sec, otpUtf8, cfgDigits, cfgPeriod, cfgWindow);
                if (!sec.empty()) SecureZeroMemory(sec.data(), sec.size());
                totpMsg = totpOk ? L"TOTP Valid!" : L"TOTP Invalid (or enter a backup code at real login)";
            }

            std::wstring pwMsg = pwOk
                ? L"Password OK"
                : (L"Password FAILED (Error " + std::to_wstring(pwErr) + L" — use local password, not PIN)");

            diagDryRunRan = true;
            diagDryRunOk = (pwOk != FALSE) && totpOk;
            diagDryRunResult = comp + L"\\" + u.username + L":  " + pwMsg + L"   |   " + totpMsg;
            SetStatus(diagDryRunOk ? L"Login dry-run passed!" : L"Login dry-run reported an issue (see details above).",
                diagDryRunOk, !diagDryRunOk);
        }

        Gdiplus::RectF FindHitRect(int id) const
        {
            for (const auto& hr : hitRects)
                if (hr.id == id) return hr.rect;
            return {};
        }

        void OnClick(int id)
        {
            switch (id)
            {
            case HIT_NAV_SETUP:   SwitchTab(TAB_SETUP); return;
            case HIT_NAV_PICTURE: SwitchTab(TAB_PICTURE); return;
            case HIT_NAV_USERS:   SwitchTab(TAB_USERS); return;
            case HIT_NAV_ENROLL:  SwitchTab(TAB_ENROLL); return;
            case HIT_NAV_BACKUP:  SwitchTab(TAB_BACKUP); return;
            case HIT_NAV_DIAG:    SwitchTab(TAB_DIAG); return;
            case HIT_THEME_CYCLE:
                themeMode = (themeMode + 1) % 3;
                ApplyTheme();
                return;

            case HIT_BTN_INSTALL:   OnInstallOrUpdate(); return;
            case HIT_BTN_UNINSTALL: OnUninstall(); return;
            case HIT_TOGGLE_REMOVE_SECRETS: removeSecretsOnUninstall = !removeSecretsOnUninstall; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_EXCLUDED_DROPDOWN: OnPickExcludedMenu(FindHitRect(id)); return;
            case HIT_DIGITS_6: cfgDigits = 6; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_DIGITS_8: cfgDigits = 8; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_PER_15:   cfgPeriod = 15; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_PER_30:   cfgPeriod = 30; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_PER_60:   cfgPeriod = 60; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_WIN_0:    cfgWindow = 0; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_WIN_1:    cfgWindow = 1; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_WIN_2:    cfgWindow = 2; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_TOGGLE_UNLOCK:    cfgRequireUnlock = !cfgRequireUnlock; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_TOGGLE_RDPONLY:   cfgRdpOnly = !cfgRdpOnly; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_TOGGLE_PWFIRST:   cfgVerifyPwFirst = !cfgVerifyPwFirst; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_TOGGLE_NODEFAULT: cfgNoDefault = !cfgNoDefault; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_TOGGLE_LOG:       cfgLogging = !cfgLogging; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_BTN_SAVE_CFG: OnSaveSettings(); return;

            case HIT_BTN_PICK_PIC:  OnPickPicture(); return;
            case HIT_BTN_RESET_PIC: OnResetPicture(); return;

            case HIT_USERS_REFRESH:
                RefreshUsers(); RefreshDiagnostics();
                SetStatus(L"Refreshed all user statuses.", true, false);
                return;
            case HIT_USERS_HARDEN: OnHardenRegistry(); return;

            case HIT_ENROLL_USER_DROP: OnEnrollUserMenu(FindHitRect(id)); return;
            case HIT_ENROLL_REFRESH: RefreshUsers(); SetStatus(L"Refreshed accounts.", true, false); return;
            case HIT_BTN_ENROLL_GEN: OnEnrollGenerate(); return;
            case HIT_BTN_ENROLL_COPYKEY:
                if (!enrollBase32.empty() && CopyTextToClipboard(hwnd, enrollBase32))
                    SetStatus(L"Copied manual Base32 setup key to clipboard.", true, false);
                return;
            case HIT_BTN_ENROLL_VERIFY: OnEnrollVerifyCode(); return;
            case HIT_BTN_ENROLL_RESET:  OnEnrollReset(); return;

            case HIT_BK_USER_DROP: OnBackupUserMenu(FindHitRect(id)); return;
            case HIT_BK_REFRESH: RefreshUsers(); SetStatus(L"Refreshed accounts.", true, false); return;
            case HIT_BK_COUNT_6:  backupGenCount = 6;  InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_BK_COUNT_8:  backupGenCount = 8;  InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_BK_COUNT_10: backupGenCount = 10; InvalidateRect(hwnd, nullptr, FALSE); return;
            case HIT_BK_GEN:   OnBackupGenerate(); return;
            case HIT_BK_COPY:
                if (!visibleBackupCodes.empty() && CopyTextToClipboard(hwnd, FormatBackupCodesText()))
                    SetStatus(L"Copied all " + std::to_wstring(visibleBackupCodes.size()) + L" backup codes.", true, false);
                return;
            case HIT_BK_SAVE:  OnBackupSaveFile(); return;
            case HIT_BK_CLEAR: OnBackupClear(); return;

            case HIT_DIAG_HARDEN:    OnHardenRegistry(); return;
            case HIT_DIAG_USER_DROP: OnDiagUserMenu(FindHitRect(id)); return;
            case HIT_DIAG_TEST:      OnDiagTestLogin(); return;
            case HIT_DIAG_LOG_REFRESH:
                RefreshDiagnostics();
                SetStatus(L"Diagnostics & log refreshed.", true, false);
                return;
            case HIT_DIAG_LOG_OPEN:
                if (PathFileExistsW(LOG_FILE_PATH))
                    ShellExecuteW(hwnd, L"open", L"notepad.exe", LOG_FILE_PATH, nullptr, SW_SHOWNORMAL);
                else
                    SetStatus(L"No log file exists yet (enable Debug Logging first).", false, true);
                return;
            case HIT_DIAG_LOG_CLEAR:
                if (PathFileExistsW(LOG_FILE_PATH))
                {
                    DeleteFileW(LOG_FILE_PATH);
                    RefreshDiagnostics();
                    SetStatus(L"Cleared log file.", true, false);
                }
                return;
            }

            if (id >= HIT_BK_CODE_BASE && id < HIT_BK_CODE_BASE + static_cast<int>(visibleBackupCodes.size()))
            {
                int idx = id - HIT_BK_CODE_BASE;
                if (CopyTextToClipboard(hwnd, visibleBackupCodes[idx]))
                    SetStatus(L"Copied backup code " + visibleBackupCodes[idx] + L" to clipboard.", true, false);
            }
            else if (id >= HIT_USR_ENROLL_BASE && id < HIT_USR_ENROLL_BASE + static_cast<int>(users.size()))
            {
                enrollUserIdx = id - HIT_USR_ENROLL_BASE;
                ClearSensitiveMemory();
                verifyState = 0;
                SwitchTab(TAB_ENROLL);
            }
            else if (id >= HIT_USR_BACKUP_BASE && id < HIT_USR_BACKUP_BASE + static_cast<int>(users.size()))
            {
                backupUserIdx = id - HIT_USR_BACKUP_BASE;
                ClearVisibleBackupCodes();
                SwitchTab(TAB_BACKUP);
            }
            else if (id >= HIT_USR_EXCL_BASE && id < HIT_USR_EXCL_BASE + static_cast<int>(users.size()))
            {
                int idx = id - HIT_USR_EXCL_BASE;
                cfgExcluded = ToggleUserInExcludedList(cfgExcluded, users[idx].username);
                if (RegKeyExists(HKEY_LOCAL_MACHINE, REG_CLSID_PATH))
                    SetRegString(HKEY_LOCAL_MACHINE, REG_CLSID_PATH, L"excluded_account", cfgExcluded);
                RefreshUsers();
                SetStatus(L"Updated excluded accounts.", true, false);
            }
        }

        // -------------------------------------------------------------------
        // Rendering
        // -------------------------------------------------------------------
        void Render(HDC hdcWin, int width, int height)
        {
            HDC memDC = CreateCompatibleDC(hdcWin);
            HBITMAP memBmp = CreateCompatibleBitmap(hdcWin, width, height);
            HGDIOBJ oldBmp = SelectObject(memDC, memBmp);

            {
                Gdiplus::Graphics g(memDC);
                g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
                g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);
                g.Clear(pal.bg);

                hitRects.clear();

                Gdiplus::FontFamily uiFam(L"Segoe UI");
                Gdiplus::FontFamily monoFam(L"Consolas");
                Gdiplus::Font fBrand(&uiFam, S(15.5f), Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                Gdiplus::Font fTitle(&uiFam, S(18.5f), Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                Gdiplus::Font fSub(&uiFam, S(12.0f), Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
                Gdiplus::Font fLabel(&uiFam, S(10.0f), Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                Gdiplus::Font fBody(&uiFam, S(12.5f), Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
                Gdiplus::Font fBodyBold(&uiFam, S(12.5f), Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                Gdiplus::Font fPill(&uiFam, S(11.0f), Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                Gdiplus::Font fCode(&monoFam, S(15.0f), Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                Gdiplus::Font fCodeSm(&monoFam, S(12.0f), Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
                Gdiplus::Font fLog(&monoFam, S(11.0f), Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);

                Gdiplus::SolidBrush brPrimary(pal.textPrimary);
                Gdiplus::SolidBrush brSecondary(pal.textSecondary);
                Gdiplus::SolidBrush brMuted(pal.textMuted);

                Gdiplus::StringFormat sfLeft;
                sfLeft.SetAlignment(Gdiplus::StringAlignmentNear);
                sfLeft.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                sfLeft.SetTrimming(Gdiplus::StringTrimmingEllipsisCharacter);

                Gdiplus::StringFormat sfCenter;
                sfCenter.SetAlignment(Gdiplus::StringAlignmentCenter);
                sfCenter.SetLineAlignment(Gdiplus::StringAlignmentCenter);

                auto drawButton = [&](int id, const Gdiplus::RectF& r, const wchar_t* label,
                    bool enabled, bool primary, bool danger)
                {
                    bool hot = enabled && (hotId == id);
                    bool press = enabled && (pressedId == id);
                    Gdiplus::Color fill, border, txt;
                    if (!enabled) { fill = pal.btnDisabled; border = pal.cardBorder; txt = pal.textDisabled; }
                    else if (primary) { fill = press ? pal.accentPress : (hot ? pal.accentHover : pal.accent); border = pal.accentHover; txt = pal.accentText; }
                    else if (danger) { fill = hot ? pal.dangerHover : pal.dangerBg; border = pal.dangerBorder; txt = pal.dangerText; }
                    else { fill = press ? pal.btnSecPress : (hot ? pal.btnSecHover : pal.btnSec); border = hot ? pal.accent : pal.cardBorder; txt = pal.textPrimary; }

                    FillRoundedRect(g, r, S(7), fill);
                    DrawRoundedRect(g, r, S(7), border, S(1.0f));
                    Gdiplus::SolidBrush brTxt(txt);
                    g.DrawString(label, -1, &fBodyBold, r, &sfCenter, &brTxt);
                    hitRects.push_back({ id, r, enabled });
                };

                auto drawDropdown = [&](int id, const Gdiplus::RectF& r, const std::wstring& text, bool enabled = true)
                {
                    bool hot = enabled && (hotId == id);
                    FillRoundedRect(g, r, S(7), hot ? pal.btnSecHover : pal.input);
                    DrawRoundedRect(g, r, S(7), hot ? pal.accent : pal.cardBorder, S(1.0f));
                    Gdiplus::RectF tr(r.X + S(12), r.Y, r.Width - S(32), r.Height);
                    g.DrawString(text.c_str(), -1, &fBodyBold, tr, &sfLeft, &brPrimary);
                    Gdiplus::Pen cp(pal.textSecondary, S(1.6f));
                    float cx = r.X + r.Width - S(15), cy = r.Y + r.Height * 0.5f;
                    g.DrawLine(&cp, cx - S(4), cy - S(2), cx, cy + S(2.5f));
                    g.DrawLine(&cp, cx, cy + S(2.5f), cx + S(4), cy - S(2));
                    hitRects.push_back({ id, r, enabled });
                };

                auto drawToggle = [&](int id, float x, float y, bool on, const wchar_t* label)
                {
                    Gdiplus::RectF track(x, y, S(36), S(20));
                    FillRoundedRect(g, track, S(10), on ? pal.accent : pal.btnSec);
                    DrawRoundedRect(g, track, S(10), on ? pal.accentHover : pal.cardBorder, S(1.0f));
                    float kx = on ? (track.X + track.Width - S(17)) : (track.X + S(3));
                    Gdiplus::SolidBrush brKnob(Gdiplus::Color(255, 255, 255, 255));
                    g.FillEllipse(&brKnob, kx, track.Y + S(3), S(14), S(14));
                    Gdiplus::RectF lr(track.X + track.Width + S(9), track.Y - S(2), S(250), S(24));
                    g.DrawString(label, -1, &fBody, lr, &sfLeft, &brPrimary);
                    hitRects.push_back({ id, Gdiplus::RectF(x, y - S(2), S(290), S(24)), true });
                };

                // ===========================================================
                // LEFT SIDEBAR
                // ===========================================================
                const float sbW = S(SIDEBAR_W);
                {
                    Gdiplus::SolidBrush brSb(pal.sidebar);
                    g.FillRectangle(&brSb, 0.0f, 0.0f, sbW, static_cast<float>(height));
                    Gdiplus::Pen divPen(pal.sidebarDiv, S(1.0f));
                    g.DrawLine(&divPen, sbW, 0.0f, sbW, static_cast<float>(height));

                    Gdiplus::RectF badge(S(18), S(20), S(36), S(36));
                    FillRoundedRect(g, badge, S(9), pal.bluePillBg);
                    DrawRoundedRect(g, badge, S(9), pal.accent, S(1.2f));
                    {
                        Gdiplus::Pen ip(pal.bluePillText, S(1.8f));
                        float cx = badge.X + badge.Width * 0.5f, cy = badge.Y + badge.Height * 0.5f;
                        Gdiplus::PointF pts[5] = {
                            { cx, cy - S(9) }, { cx + S(8), cy - S(5) },
                            { cx + S(7), cy + S(3) }, { cx, cy + S(9) }, { cx - S(7), cy + S(3) }
                        };
                        g.DrawLine(&ip, pts[0], pts[1]);
                        g.DrawLine(&ip, pts[1], pts[2]);
                        g.DrawLine(&ip, pts[2], pts[3]);
                        g.DrawLine(&ip, pts[3], pts[4]);
                        g.DrawLine(&ip, pts[4], Gdiplus::PointF(cx - S(8), cy - S(5)));
                        g.DrawLine(&ip, Gdiplus::PointF(cx - S(8), cy - S(5)), pts[0]);
                    }
                    g.DrawString(L"TOTP Manager", -1, &fBrand, Gdiplus::PointF(S(64), S(21)), &brPrimary);
                    Gdiplus::SolidBrush brStatDot(isInstalled ? pal.greenText : pal.amberText);
                    g.DrawString(isInstalled ? L"\x25CF Installed" : L"\x25CF Not Installed",
                        -1, &fPill, Gdiplus::PointF(S(64), S(41)), &brStatDot);

                    const wchar_t* navLabels[6] = {
                        L"Setup & Settings",
                        L"Tile Picture",
                        L"Users Overview",
                        L"TOTP Enrollment",
                        L"Backup Codes",
                        L"Diagnostics & Logs"
                    };
                    const wchar_t* navIcons[6] = { L"\x2699", L"\x25A3", L"\x25CE", L"\x25A6", L"\x26BF", L"\x26A1" };
                    const int navIds[6] = { HIT_NAV_SETUP, HIT_NAV_PICTURE, HIT_NAV_USERS, HIT_NAV_ENROLL, HIT_NAV_BACKUP, HIT_NAV_DIAG };

                    float ny = S(82);
                    for (int i = 0; i < 6; ++i)
                    {
                        Gdiplus::RectF nr(S(12), ny, sbW - S(24), S(40));
                        bool active = (activeTab == i);
                        bool hot = (hotId == navIds[i]);
                        if (active || hot)
                            FillRoundedRect(g, nr, S(8), active ? pal.navActive : pal.navHover);
                        if (active)
                            FillRoundedRect(g, Gdiplus::RectF(nr.X + S(3), nr.Y + S(9), S(3.5f), S(22)), S(2), pal.accent);
                        Gdiplus::SolidBrush brNav(active ? pal.textPrimary : pal.textSecondary);
                        g.DrawString(navIcons[i], -1, &fBodyBold,
                            Gdiplus::RectF(nr.X + S(10), nr.Y, S(24), nr.Height), &sfCenter,
                            active ? &brPrimary : &brSecondary);
                        g.DrawString(navLabels[i], -1, active ? &fBodyBold : &fBody,
                            Gdiplus::RectF(nr.X + S(38), nr.Y, nr.Width - S(42), nr.Height), &sfLeft, &brNav);
                        hitRects.push_back({ navIds[i], nr, true });
                        ny += S(44);
                    }

                    // Theme switcher pill at bottom of sidebar
                    const wchar_t* thLabel = (themeMode == 0) ? L"Theme: Auto (Windows)"
                        : (themeMode == 1 ? L"Theme: Dark" : L"Theme: Light");
                    Gdiplus::RectF thRect(S(14), static_cast<float>(height) - S(76), sbW - S(28), S(28));
                    bool thHot = (hotId == HIT_THEME_CYCLE);
                    FillRoundedRect(g, thRect, S(7), thHot ? pal.btnSecHover : pal.btnSec);
                    DrawRoundedRect(g, thRect, S(7), thHot ? pal.accent : pal.cardBorder, S(1.0f));
                    g.DrawString(thLabel, -1, &fPill, thRect, &sfCenter, &brPrimary);
                    hitRects.push_back({ HIT_THEME_CYCLE, thRect, true });

                    g.DrawString(GetComputerNameStr().c_str(), -1, &fLabel,
                        Gdiplus::PointF(S(16), static_cast<float>(height) - S(38)), &brMuted);
                    g.DrawString(L"Safe Mode bypass active", -1, &fSub,
                        Gdiplus::PointF(S(16), static_cast<float>(height) - S(23)), &brMuted);
                }

                // ===========================================================
                // MAIN CONTENT
                // ===========================================================
                const float cx = sbW + S(24);
                const float cw = static_cast<float>(width) - cx - S(24);

                if (activeTab == TAB_SETUP)
                {
                    g.DrawString(L"Setup & Settings", -1, &fTitle, Gdiplus::PointF(cx, S(18)), &brPrimary);
                    g.DrawString(L"Install, uninstall, scenarios, custom labels, and behavior settings",
                        -1, &fSub, Gdiplus::PointF(cx, S(44)), &brSecondary);

                    // Status & Install Card
                    Gdiplus::RectF stCard(cx, S(70), cw, S(104));
                    FillRoundedRect(g, stCard, S(10), pal.card);
                    DrawRoundedRect(g, stCard, S(10), pal.cardBorder, S(1.0f));

                    Gdiplus::RectF pill(stCard.X + S(16), stCard.Y + S(14), S(155), S(24));
                    FillRoundedRect(g, pill, S(12), isInstalled ? pal.greenBg : pal.amberBg);
                    Gdiplus::SolidBrush brSt(isInstalled ? pal.greenText : pal.amberText);
                    g.DrawString(isInstalled ? L"\x25CF  Provider Installed" : L"\x25CF  Not Installed",
                        -1, &fPill, pill, &sfCenter, &brSt);

                    std::wstring filtTxt = filterInstalled
                        ? L"Filter active (enforces TOTP at logon)"
                        : L"DLLs embedded inside this EXE — ready to install";
                    g.DrawString(filtTxt.c_str(), -1, &fSub,
                        Gdiplus::RectF(pill.X + pill.Width + S(12), pill.Y, stCard.Width - pill.Width - S(44), pill.Height),
                        &sfLeft, &brSecondary);

                    drawButton(HIT_BTN_INSTALL, Gdiplus::RectF(stCard.X + S(16), stCard.Y + S(50), S(168), S(38)),
                        isInstalled ? L"Update / Reinstall" : L"Install Provider", true, true, false);
                    drawButton(HIT_BTN_UNINSTALL, Gdiplus::RectF(stCard.X + S(196), stCard.Y + S(50), S(120), S(38)),
                        L"Uninstall", isInstalled, false, true);
                    drawToggle(HIT_TOGGLE_REMOVE_SECRETS, stCard.X + S(334), stCard.Y + S(59),
                        removeSecretsOnUninstall, L"Delete secrets on uninstall");

                    // Configuration Card
                    Gdiplus::RectF cfgCard(cx, S(186), cw, S(446));
                    FillRoundedRect(g, cfgCard, S(10), pal.card);
                    DrawRoundedRect(g, cfgCard, S(10), pal.cardBorder, S(1.0f));

                    float colW = (cw - S(46)) / 2.0f;
                    g.DrawString(L"ISSUER NAME (AUTHENTICATOR APP)", -1, &fLabel,
                        Gdiplus::PointF(cfgCard.X + S(16), cfgCard.Y + S(12)), &brMuted);
                    Gdiplus::RectF issBox(cfgCard.X + S(16), cfgCard.Y + S(32), colW, S(34));
                    FillRoundedRect(g, issBox, S(7), pal.input);
                    DrawRoundedRect(g, issBox, S(7), pal.cardBorder, S(1.0f));

                    g.DrawString(L"LOGIN TILE TITLE", -1, &fLabel,
                        Gdiplus::PointF(cfgCard.X + S(16) + colW + S(14), cfgCard.Y + S(12)), &brMuted);
                    Gdiplus::RectF txtBox(cfgCard.X + S(16) + colW + S(14), cfgCard.Y + S(32), colW, S(34));
                    FillRoundedRect(g, txtBox, S(7), pal.input);
                    DrawRoundedRect(g, txtBox, S(7), pal.cardBorder, S(1.0f));

                    // Custom field labels (blank = default)
                    float lblW = (cw - S(56)) / 3.0f;
                    const wchar_t* lblTitles[3] = { L"USERNAME LABEL (OPTIONAL)", L"PASSWORD LABEL (OPTIONAL)", L"OTP LABEL (OPTIONAL)" };
                    for (int i = 0; i < 3; ++i)
                    {
                        float lx = cfgCard.X + S(16) + i * (lblW + S(12));
                        g.DrawString(lblTitles[i], -1, &fLabel, Gdiplus::PointF(lx, cfgCard.Y + S(76)), &brMuted);
                        Gdiplus::RectF lb(lx, cfgCard.Y + S(96), lblW, S(34));
                        FillRoundedRect(g, lb, S(7), pal.input);
                        DrawRoundedRect(g, lb, S(7), pal.cardBorder, S(1.0f));
                    }

                    // Excluded Accounts (multi-select)
                    g.DrawString(L"EXCLUDED RECOVERY ACCOUNTS (SKIPS 2FA — MULTI-SELECT)", -1, &fLabel,
                        Gdiplus::PointF(cfgCard.X + S(16), cfgCard.Y + S(140)), &brMuted);
                    drawDropdown(HIT_EXCLUDED_DROPDOWN,
                        Gdiplus::RectF(cfgCard.X + S(16), cfgCard.Y + S(160), cw - S(32), S(34)),
                        cfgExcluded.empty() ? L"None (Require TOTP for all accounts)" : cfgExcluded);

                    // Segmented selectors: Digits | Period | Grace Window
                    auto drawSeg = [&](int id, float x, float y, float w, const wchar_t* lbl, bool sel)
                    {
                        Gdiplus::RectF r(x, y, w, S(32));
                        bool hot = (hotId == id);
                        FillRoundedRect(g, r, S(7), sel ? pal.accent : (hot ? pal.btnSecHover : pal.input));
                        DrawRoundedRect(g, r, S(7), sel ? pal.accentHover : pal.cardBorder, S(1.0f));
                        Gdiplus::SolidBrush br(sel ? pal.accentText : pal.textPrimary);
                        g.DrawString(lbl, -1, &fBodyBold, r, &sfCenter, &br);
                        hitRects.push_back({ id, r, true });
                    };

                    g.DrawString(L"OTP DIGITS", -1, &fLabel, Gdiplus::PointF(cfgCard.X + S(16), cfgCard.Y + S(206)), &brMuted);
                    drawSeg(HIT_DIGITS_6, cfgCard.X + S(16),  cfgCard.Y + S(226), S(68), L"6", cfgDigits == 6);
                    drawSeg(HIT_DIGITS_8, cfgCard.X + S(90),  cfgCard.Y + S(226), S(68), L"8", cfgDigits == 8);

                    g.DrawString(L"PERIOD", -1, &fLabel, Gdiplus::PointF(cfgCard.X + S(186), cfgCard.Y + S(206)), &brMuted);
                    drawSeg(HIT_PER_15, cfgCard.X + S(186), cfgCard.Y + S(226), S(56), L"15s", cfgPeriod == 15);
                    drawSeg(HIT_PER_30, cfgCard.X + S(248), cfgCard.Y + S(226), S(56), L"30s", cfgPeriod == 30);
                    drawSeg(HIT_PER_60, cfgCard.X + S(310), cfgCard.Y + S(226), S(56), L"60s", cfgPeriod == 60);

                    g.DrawString(L"EXPIRY GRACE WINDOW", -1, &fLabel, Gdiplus::PointF(cfgCard.X + S(394), cfgCard.Y + S(206)), &brMuted);
                    drawSeg(HIT_WIN_0, cfgCard.X + S(394), cfgCard.Y + S(226), S(78), L"Strict", cfgWindow == 0);
                    drawSeg(HIT_WIN_1, cfgCard.X + S(478), cfgCard.Y + S(226), S(82), L"\u00B1 30s", cfgWindow == 1);
                    drawSeg(HIT_WIN_2, cfgCard.X + S(566), cfgCard.Y + S(226), S(80), L"\u00B1 60s", cfgWindow == 2);

                    // Scenario & Behavior Toggles (2 columns)
                    drawToggle(HIT_TOGGLE_UNLOCK,    cfgCard.X + S(16),  cfgCard.Y + S(274), cfgRequireUnlock, L"Require TOTP on Workstation Unlock");
                    drawToggle(HIT_TOGGLE_PWFIRST,   cfgCard.X + S(16),  cfgCard.Y + S(308), cfgVerifyPwFirst, L"Instant password check before OTP");
                    drawToggle(HIT_TOGGLE_LOG,       cfgCard.X + S(16),  cfgCard.Y + S(342), cfgLogging,       L"Enable debug logging (C:\\totp...log)");
                    drawToggle(HIT_TOGGLE_RDPONLY,   cfgCard.X + S(338), cfgCard.Y + S(274), cfgRdpOnly,       L"RDP sessions only (skip local login)");
                    drawToggle(HIT_TOGGLE_NODEFAULT, cfgCard.X + S(338), cfgCard.Y + S(308), cfgNoDefault,     L"Don't auto-select tile (no_default)");

                    drawButton(HIT_BTN_SAVE_CFG,
                        Gdiplus::RectF(cfgCard.X + S(16), cfgCard.Y + S(388), S(160), S(38)),
                        L"Save Settings", true, false, false);
                    g.DrawString(L"Applies immediately to next Windows logon/unlock.",
                        -1, &fSub, Gdiplus::RectF(cfgCard.X + S(190), cfgCard.Y + S(388), cw - S(206), S(38)),
                        &sfLeft, &brMuted);
                }
                else if (activeTab == TAB_PICTURE)
                {
                    g.DrawString(L"Login Tile Picture", -1, &fTitle, Gdiplus::PointF(cx, S(18)), &brPrimary);
                    g.DrawString(L"Choose any PNG, JPG, BMP, or GIF \u2014 cropped & saved as 128\u00D7128 square BMP",
                        -1, &fSub, Gdiplus::PointF(cx, S(44)), &brSecondary);

                    Gdiplus::RectF card(cx, S(70), cw, S(460));
                    FillRoundedRect(g, card, S(10), pal.card);
                    DrawRoundedRect(g, card, S(10), pal.cardBorder, S(1.0f));

                    Gdiplus::RectF stage(card.X + S(24), card.Y + S(24), card.Width - S(48), S(304));
                    FillRoundedRect(g, stage, S(10), pal.input);
                    DrawRoundedRect(g, stage, S(10), pal.cardBorder, S(1.0f));

                    // SQUARE 148x148 tile preview (no circular clipping)
                    float sqSize = S(148);
                    float sqX = stage.X + (stage.Width - sqSize) * 0.5f;
                    float sqY = stage.Y + S(34);
                    Gdiplus::RectF sqRect(sqX, sqY, sqSize, sqSize);

                    if (previewBmp)
                    {
                        g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
                        g.DrawImage(previewBmp.get(), sqRect);
                    }
                    else
                    {
                        Gdiplus::SolidBrush brPh(pal.btnSec);
                        g.FillRectangle(&brPh, sqRect);
                    }
                    Gdiplus::Pen sqBorder(pal.accent, S(2.0f));
                    g.DrawRectangle(&sqBorder, sqRect);

                    g.DrawString(cfgLoginText.c_str(), -1, &fTitle,
                        Gdiplus::RectF(stage.X, sqY + sqSize + S(18), stage.Width, S(28)),
                        &sfCenter, &brPrimary);

                    std::wstring srcLabel = previewIsCustom
                        ? (L"Custom square tile active: " + cfgBitmapPath)
                        : L"Currently using built-in default square tile picture";
                    g.DrawString(srcLabel.c_str(), -1, &fSub,
                        Gdiplus::RectF(stage.X + S(16), sqY + sqSize + S(48), stage.Width - S(32), S(24)),
                        &sfCenter, &brSecondary);

                    drawButton(HIT_BTN_PICK_PIC,
                        Gdiplus::RectF(card.X + S(24), card.Y + S(354), S(200), S(40)),
                        L"Select Picture...", true, true, false);
                    drawButton(HIT_BTN_RESET_PIC,
                        Gdiplus::RectF(card.X + S(238), card.Y + S(354), S(160), S(40)),
                        L"Reset to Default", previewIsCustom, false, false);

                    g.DrawString(L"Saved to C:\\ProgramData\\TOTPCredentialProvider\\tileimage.bmp so LogonUI can always read it.",
                        -1, &fSub, Gdiplus::RectF(card.X + S(24), card.Y + S(412), card.Width - S(48), S(24)),
                        &sfLeft, &brMuted);
                }
                else if (activeTab == TAB_USERS)
                {
                    g.DrawString(L"Users Overview", -1, &fTitle, Gdiplus::PointF(cx, S(18)), &brPrimary);
                    g.DrawString(L"All enabled local Windows accounts, TOTP status, backup codes, and quick actions",
                        -1, &fSub, Gdiplus::PointF(cx, S(44)), &brSecondary);

                    drawButton(HIT_USERS_REFRESH, Gdiplus::RectF(cx, S(70), S(115), S(34)), L"\x21BB  Refresh", true, false, false);
                    drawButton(HIT_USERS_HARDEN, Gdiplus::RectF(cx + S(127), S(70), S(195), S(34)),
                        regHardened ? L"Registry ACLs Hardened" : L"Harden Registry ACLs", !regHardened, !regHardened, false);

                    Gdiplus::RectF tbl(cx, S(116), cw, S(516));
                    FillRoundedRect(g, tbl, S(10), pal.card);
                    DrawRoundedRect(g, tbl, S(10), pal.cardBorder, S(1.0f));

                    // Table Header
                    float hy = tbl.Y + S(10);
                    g.DrawString(L"ACCOUNT",      -1, &fLabel, Gdiplus::PointF(tbl.X + S(16), hy), &brMuted);
                    g.DrawString(L"TOTP STATUS",  -1, &fLabel, Gdiplus::PointF(tbl.X + S(155), hy), &brMuted);
                    g.DrawString(L"BACKUP CODES", -1, &fLabel, Gdiplus::PointF(tbl.X + S(275), hy), &brMuted);
                    g.DrawString(L"2FA POLICY",   -1, &fLabel, Gdiplus::PointF(tbl.X + S(388), hy), &brMuted);
                    g.DrawString(L"QUICK ACTIONS",-1, &fLabel, Gdiplus::PointF(tbl.X + S(482), hy), &brMuted);

                    float ry = tbl.Y + S(32);
                    float rowH = S(46);
                    for (size_t i = 0; i < users.size() && i < 10; ++i)
                    {
                        const auto& u = users[i];
                        Gdiplus::RectF rr(tbl.X + S(12), ry, tbl.Width - S(24), rowH - S(4));
                        FillRoundedRect(g, rr, S(8), pal.input);
                        DrawRoundedRect(g, rr, S(8), pal.cardBorder, S(1.0f));

                        g.DrawString(u.username.c_str(), -1, &fBodyBold,
                            Gdiplus::RectF(rr.X + S(12), rr.Y, S(125), rr.Height), &sfLeft, &brPrimary);

                        // TOTP pill
                        Gdiplus::RectF pT(rr.X + S(142), rr.Y + S(10), S(102), S(22));
                        FillRoundedRect(g, pT, S(11), u.enrolled ? pal.greenBg : pal.amberBg);
                        Gdiplus::SolidBrush brT(u.enrolled ? pal.greenText : pal.amberText);
                        g.DrawString(u.enrolled ? L"Enrolled" : L"Not Enrolled", -1, &fPill, pT, &sfCenter, &brT);

                        // Backup pill
                        Gdiplus::RectF pB(rr.X + S(256), rr.Y + S(10), S(95), S(22));
                        FillRoundedRect(g, pB, S(11), u.backupCount > 0 ? pal.bluePillBg : pal.btnSec);
                        Gdiplus::SolidBrush brB(u.backupCount > 0 ? pal.bluePillText : pal.textSecondary);
                        std::wstring bkTxt = u.backupCount > 0 ? (std::to_wstring(u.backupCount) + L" active") : L"None";
                        g.DrawString(bkTxt.c_str(), -1, &fPill, pB, &sfCenter, &brB);

                        // Policy pill
                        Gdiplus::RectF pE(rr.X + S(363), rr.Y + S(10), S(82), S(22));
                        FillRoundedRect(g, pE, S(11), u.excluded ? pal.amberBg : pal.btnSec);
                        Gdiplus::SolidBrush brE(u.excluded ? pal.amberText : pal.textSecondary);
                        g.DrawString(u.excluded ? L"Excluded" : L"Required", -1, &fPill, pE, &sfCenter, &brE);

                        // Action buttons
                        int idx = static_cast<int>(i);
                        drawButton(HIT_USR_ENROLL_BASE + idx,
                            Gdiplus::RectF(rr.X + S(458), rr.Y + S(7), S(56), S(28)), L"QR", true, false, false);
                        drawButton(HIT_USR_BACKUP_BASE + idx,
                            Gdiplus::RectF(rr.X + S(520), rr.Y + S(7), S(58), S(28)), L"Codes", true, false, false);
                        drawButton(HIT_USR_EXCL_BASE + idx,
                            Gdiplus::RectF(rr.X + S(584), rr.Y + S(7), S(48), S(28)),
                            u.excluded ? L"Req" : L"Skip", true, false, false);

                        ry += rowH;
                    }
                }
                else if (activeTab == TAB_ENROLL)
                {
                    g.DrawString(L"TOTP Enrollment", -1, &fTitle, Gdiplus::PointF(cx, S(18)), &brPrimary);
                    g.DrawString(L"Enroll accounts with Google Authenticator, Microsoft Authenticator, or any TOTP app",
                        -1, &fSub, Gdiplus::PointF(cx, S(44)), &brSecondary);

                    Gdiplus::RectF accCard(cx, S(70), cw, S(94));
                    FillRoundedRect(g, accCard, S(10), pal.card);
                    DrawRoundedRect(g, accCard, S(10), pal.cardBorder, S(1.0f));
                    g.DrawString(L"TARGET WINDOWS ACCOUNT", -1, &fLabel,
                        Gdiplus::PointF(accCard.X + S(16), accCard.Y + S(12)), &brMuted);

                    std::wstring enrollName = L"(No local users)";
                    bool curEnrolled = false;
                    if (enrollUserIdx == -1) enrollName = L"All Users (Shared TOTP Secret)";
                    else if (enrollUserIdx >= 0 && enrollUserIdx < static_cast<int>(users.size()))
                    {
                        enrollName = users[enrollUserIdx].username;
                        curEnrolled = users[enrollUserIdx].enrolled;
                    }

                    drawDropdown(HIT_ENROLL_USER_DROP,
                        Gdiplus::RectF(accCard.X + S(16), accCard.Y + S(34), S(290), S(36)), enrollName, !users.empty());
                    drawButton(HIT_ENROLL_REFRESH,
                        Gdiplus::RectF(accCard.X + S(314), accCard.Y + S(34), S(38), S(36)), L"\x21BB", true, false, false);

                    if (enrollUserIdx >= 0 && enrollUserIdx < static_cast<int>(users.size()))
                    {
                        Gdiplus::RectF pill(accCard.X + S(366), accCard.Y + S(40), S(130), S(24));
                        FillRoundedRect(g, pill, S(12), curEnrolled ? pal.greenBg : pal.amberBg);
                        Gdiplus::SolidBrush brP(curEnrolled ? pal.greenText : pal.amberText);
                        g.DrawString(curEnrolled ? L"\x25CF  Enrolled" : L"\x25CF  Not Enrolled",
                            -1, &fPill, pill, &sfCenter, &brP);
                    }

                    Gdiplus::RectF qrCard(cx, S(178), cw, S(348));
                    FillRoundedRect(g, qrCard, S(10), pal.card);
                    DrawRoundedRect(g, qrCard, S(10), pal.cardBorder, S(1.0f));

                    if (!qrMatrix.empty())
                    {
                        float qrBoxSz = S(236);
                        Gdiplus::RectF qrBox(qrCard.X + S(20), qrCard.Y + S(24), qrBoxSz, qrBoxSz);
                        FillRoundedRect(g, qrBox, S(10), Gdiplus::Color(255, 255, 255, 255));
                        DrawRoundedRect(g, qrBox, S(10), pal.cardBorder, S(1.0f));

                        int n = static_cast<int>(qrMatrix.size());
                        float padQ = S(14), cell = (qrBoxSz - padQ * 2.0f) / static_cast<float>(n);
                        Gdiplus::SolidBrush brBlack(Gdiplus::Color(255, 12, 14, 18));
                        g.SetSmoothingMode(Gdiplus::SmoothingModeNone);
                        for (int r = 0; r < n; ++r)
                            for (int c = 0; c < n; ++c)
                                if (qrMatrix[r][c])
                                    g.FillRectangle(&brBlack,
                                        qrBox.X + padQ + c * cell, qrBox.Y + padQ + r * cell,
                                        cell + 0.4f, cell + 0.4f);
                        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);

                        float rx = qrBox.X + qrBox.Width + S(22);
                        float rw = qrCard.X + qrCard.Width - rx - S(20);

                        g.DrawString(L"1. SCAN QR CODE OR ENTER KEY MANUALLY", -1, &fLabel,
                            Gdiplus::PointF(rx, qrCard.Y + S(26)), &brMuted);
                        Gdiplus::RectF keyBox(rx, qrCard.Y + S(48), rw, S(46));
                        FillRoundedRect(g, keyBox, S(7), pal.input);
                        DrawRoundedRect(g, keyBox, S(7), pal.cardBorder, S(1.0f));
                        g.DrawString(enrollBase32.c_str(), -1, &fCodeSm,
                            Gdiplus::RectF(keyBox.X + S(10), keyBox.Y, keyBox.Width - S(20), keyBox.Height),
                            &sfLeft, &brPrimary);

                        drawButton(HIT_BTN_ENROLL_COPYKEY,
                            Gdiplus::RectF(rx, qrCard.Y + S(104), S(145), S(34)), L"Copy Setup Key", true, false, false);

                        g.DrawString(L"2. VERIFY CODE FROM AUTHENTICATOR", -1, &fLabel,
                            Gdiplus::PointF(rx, qrCard.Y + S(162)), &brMuted);

                        Gdiplus::RectF otpBox(rx, S(436), S(164), S(38));
                        FillRoundedRect(g, otpBox, S(7), pal.input);
                        DrawRoundedRect(g, otpBox, S(7),
                            verifyState == 1 ? pal.greenText : (verifyState == -1 ? pal.dangerText : pal.cardBorder), S(1.2f));
                        drawButton(HIT_BTN_ENROLL_VERIFY,
                            Gdiplus::RectF(otpBox.X + otpBox.Width + S(10), otpBox.Y, S(115), S(38)),
                            L"Verify Code", true, true, false);

                        if (verifyState == 1)
                        {
                            Gdiplus::SolidBrush brOk(pal.greenText);
                            g.DrawString(L"\x2713  Verified! Ready for Windows login.", -1, &fPill,
                                Gdiplus::PointF(rx, otpBox.Y + S(46)), &brOk);
                        }
                        else if (verifyState == -1)
                        {
                            Gdiplus::SolidBrush brBad(pal.dangerText);
                            g.DrawString(L"\x2717  Invalid code \u2014 check clock sync.", -1, &fPill,
                                Gdiplus::PointF(rx, otpBox.Y + S(46)), &brBad);
                        }
                        else
                        {
                            g.DrawString(L"Enter current code to confirm sync before locking.",
                                -1, &fSub, Gdiplus::RectF(rx, qrCard.Y + S(186), rw, S(38)), &sfLeft, &brSecondary);
                        }
                    }
                    else
                    {
                        Gdiplus::StringFormat sfWrap;
                        sfWrap.SetAlignment(Gdiplus::StringAlignmentCenter);
                        sfWrap.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                        float cy = qrCard.Y + qrCard.Height * 0.5f;
                        std::wstring heading = curEnrolled
                            ? (enrollName + L" is already enrolled in TOTP")
                            : (L"Ready to enroll " + enrollName);
                        g.DrawString(heading.c_str(), -1, &fBodyBold,
                            Gdiplus::RectF(qrCard.X + S(32), cy - S(48), qrCard.Width - S(64), S(28)), &sfWrap, &brPrimary);
                        g.DrawString(
                            L"Click \"Enroll / Generate QR\" below to create a cryptographic TOTP secret and display "
                            L"the scannable QR code directly here \u2014 plus verify a live code before signing out.",
                            -1, &fBody, Gdiplus::RectF(qrCard.X + S(48), cy - S(12), qrCard.Width - S(96), S(64)),
                            &sfWrap, &brSecondary);
                    }

                    float by = S(544);
                    drawButton(HIT_BTN_ENROLL_GEN, Gdiplus::RectF(cx, by, S(200), S(40)),
                        curEnrolled ? L"Re-Enroll / New QR" : L"Enroll / Generate QR", !users.empty(), true, false);
                    drawButton(HIT_BTN_ENROLL_RESET, Gdiplus::RectF(cx + S(214), by, S(165), S(40)),
                        L"Remove TOTP", (enrollUserIdx >= 0 && curEnrolled), false, true);
                }
                else if (activeTab == TAB_BACKUP)
                {
                    g.DrawString(L"Backup Codes", -1, &fTitle, Gdiplus::PointF(cx, S(18)), &brPrimary);
                    g.DrawString(L"Optional single-use recovery codes (salted SHA-256 + DPAPI) for the Windows login prompt",
                        -1, &fSub, Gdiplus::PointF(cx, S(44)), &brSecondary);

                    Gdiplus::RectF accCard(cx, S(70), cw, S(106));
                    FillRoundedRect(g, accCard, S(10), pal.card);
                    DrawRoundedRect(g, accCard, S(10), pal.cardBorder, S(1.0f));
                    g.DrawString(L"WINDOWS ACCOUNT", -1, &fLabel, Gdiplus::PointF(accCard.X + S(16), accCard.Y + S(12)), &brMuted);
                    g.DrawString(L"CODES TO GENERATE", -1, &fLabel, Gdiplus::PointF(accCard.X + accCard.Width - S(150), accCard.Y + S(12)), &brMuted);

                    const UserEntry* curUser = CurrentBackupUser();
                    drawDropdown(HIT_BK_USER_DROP,
                        Gdiplus::RectF(accCard.X + S(16), accCard.Y + S(32), S(280), S(34)),
                        curUser ? curUser->username : L"(No local users)", !users.empty());
                    drawButton(HIT_BK_REFRESH, Gdiplus::RectF(accCard.X + S(304), accCard.Y + S(32), S(36), S(34)),
                        L"\x21BB", true, false, false);

                    const int counts[3] = { 6, 8, 10 };
                    const int cIds[3] = { HIT_BK_COUNT_6, HIT_BK_COUNT_8, HIT_BK_COUNT_10 };
                    float segX = accCard.X + accCard.Width - S(150);
                    for (int i = 0; i < 3; ++i)
                    {
                        Gdiplus::RectF sr(segX + i * S(46), accCard.Y + S(32), S(42), S(34));
                        bool sel = (backupGenCount == counts[i]);
                        bool hot = (hotId == cIds[i]);
                        FillRoundedRect(g, sr, S(7), sel ? pal.accent : (hot ? pal.btnSecHover : pal.input));
                        DrawRoundedRect(g, sr, S(7), sel ? pal.accentHover : pal.cardBorder, S(1.0f));
                        Gdiplus::SolidBrush br(sel ? pal.accentText : pal.textPrimary);
                        std::wstring t = std::to_wstring(counts[i]);
                        g.DrawString(t.c_str(), -1, &fBodyBold, sr, &sfCenter, &br);
                        hitRects.push_back({ cIds[i], sr, true });
                    }

                    if (curUser)
                    {
                        float py = accCard.Y + S(74);
                        Gdiplus::RectF p1(accCard.X + S(16), py, S(130), S(22));
                        FillRoundedRect(g, p1, S(11), curUser->enrolled ? pal.greenBg : pal.amberBg);
                        Gdiplus::SolidBrush br1(curUser->enrolled ? pal.greenText : pal.amberText);
                        g.DrawString(curUser->enrolled ? L"\x25CF  TOTP Enrolled" : L"\x25CF  Not Enrolled",
                            -1, &fPill, p1, &sfCenter, &br1);

                        Gdiplus::RectF p2(p1.X + p1.Width + S(10), py, S(170), S(22));
                        bool hasCodes = curUser->backupCount > 0;
                        FillRoundedRect(g, p2, S(11), hasCodes ? pal.bluePillBg : pal.btnSec);
                        Gdiplus::SolidBrush br2(hasCodes ? pal.bluePillText : pal.textSecondary);
                        std::wstring p2t = hasCodes
                            ? (std::to_wstring(curUser->backupCount) + L" backup code" + (curUser->backupCount == 1 ? L"" : L"s") + L" active")
                            : L"No backup codes";
                        g.DrawString(p2t.c_str(), -1, &fPill, p2, &sfCenter, &br2);
                    }

                    Gdiplus::RectF codesCard(cx, S(190), cw, S(338));
                    FillRoundedRect(g, codesCard, S(10), pal.card);
                    DrawRoundedRect(g, codesCard, S(10), pal.cardBorder, S(1.0f));

                    if (!visibleBackupCodes.empty())
                    {
                        Gdiplus::RectF warnRect(codesCard.X + S(16), codesCard.Y + S(14), codesCard.Width - S(32), S(34));
                        FillRoundedRect(g, warnRect, S(7), pal.amberBg);
                        DrawRoundedRect(g, warnRect, S(7), pal.amberBorder, S(1.0f));
                        Gdiplus::SolidBrush brWarn(pal.amberText);
                        g.DrawString(L"Save these codes now \u2014 click any code to copy. They won't be shown again.",
                            -1, &fPill, Gdiplus::RectF(warnRect.X + S(12), warnRect.Y, warnRect.Width - S(24), warnRect.Height),
                            &sfLeft, &brWarn);

                        float gridTop = warnRect.Y + warnRect.Height + S(14);
                        float gapX = S(12), gapY = S(10);
                        float chipW = (codesCard.Width - S(32) - gapX) / 2.0f, chipH = S(44);
                        for (size_t i = 0; i < visibleBackupCodes.size() && i < 10; ++i)
                        {
                            int col = static_cast<int>(i % 2), row = static_cast<int>(i / 2);
                            Gdiplus::RectF cr(codesCard.X + S(16) + col * (chipW + gapX),
                                gridTop + row * (chipH + gapY), chipW, chipH);
                            int cid = HIT_BK_CODE_BASE + static_cast<int>(i);
                            bool hot = (hotId == cid);
                            FillRoundedRect(g, cr, S(8), hot ? pal.chipHover : pal.chip);
                            DrawRoundedRect(g, cr, S(8), hot ? pal.accent : pal.cardBorder, S(1.0f));
                            hitRects.push_back({ cid, cr, true });

                            wchar_t ib[8];
                            swprintf_s(ib, L"%02zu", i + 1);
                            g.DrawString(ib, -1, &fCodeSm, Gdiplus::RectF(cr.X + S(14), cr.Y, S(28), cr.Height), &sfLeft, &brMuted);
                            g.DrawString(visibleBackupCodes[i].c_str(), -1, &fCode,
                                Gdiplus::RectF(cr.X + S(44), cr.Y, cr.Width - S(90), cr.Height), &sfLeft, &brPrimary);
                            if (hot)
                            {
                                Gdiplus::SolidBrush brH(pal.bluePillText);
                                g.DrawString(L"Copy", -1, &fPill,
                                    Gdiplus::RectF(cr.X + cr.Width - S(50), cr.Y, S(42), cr.Height), &sfCenter, &brH);
                            }
                        }
                    }
                    else
                    {
                        Gdiplus::StringFormat sfWrap;
                        sfWrap.SetAlignment(Gdiplus::StringAlignmentCenter);
                        sfWrap.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                        float cy = codesCard.Y + codesCard.Height * 0.5f;
                        std::wstring h = curUser
                            ? (curUser->backupCount > 0
                                ? (std::to_wstring(curUser->backupCount) + L" active backup code(s) for " + curUser->username)
                                : (L"No backup codes configured for " + curUser->username))
                            : L"No Windows accounts found";
                        g.DrawString(h.c_str(), -1, &fBodyBold,
                            Gdiplus::RectF(codesCard.X + S(32), cy - S(54), codesCard.Width - S(64), S(28)), &sfWrap, &brPrimary);
                        g.DrawString(
                            (curUser && curUser->backupCount > 0)
                                ? L"Stored securely as salted SHA-256 hashes (DPAPI-encrypted) and cannot be displayed again.\n\nEnter any unused backup code in the One-Time Password box at Windows login."
                                : L"Backup codes are optional. Generate a set of single-use recovery codes so you can still sign in if your authenticator is unavailable.",
                            -1, &fBody, Gdiplus::RectF(codesCard.X + S(42), cy - S(16), codesCard.Width - S(84), S(78)),
                            &sfWrap, &brSecondary);
                    }

                    float by = S(544);
                    bool hasUser = (curUser != nullptr && !curUser->sid.empty());
                    bool hasVis = !visibleBackupCodes.empty();
                    bool hasStored = (curUser != nullptr && curUser->backupCount > 0);
                    float gap = S(10), w1 = S(186), w2 = S(115), w3 = S(132), w4 = cw - w1 - w2 - w3 - gap * 3.0f;
                    drawButton(HIT_BK_GEN,   Gdiplus::RectF(cx, by, w1, S(40)), L"Generate New Codes", hasUser, true, false);
                    drawButton(HIT_BK_COPY,  Gdiplus::RectF(cx + w1 + gap, by, w2, S(40)), L"Copy All", hasVis, false, false);
                    drawButton(HIT_BK_SAVE,  Gdiplus::RectF(cx + w1 + w2 + gap * 2, by, w3, S(40)), L"Save to .txt", hasVis, false, false);
                    drawButton(HIT_BK_CLEAR, Gdiplus::RectF(cx + w1 + w2 + w3 + gap * 3, by, w4, S(40)), L"Clear Codes", hasStored, false, true);
                }
                else if (activeTab == TAB_DIAG)
                {
                    g.DrawString(L"Diagnostics & Logs", -1, &fTitle, Gdiplus::PointF(cx, S(18)), &brPrimary);
                    g.DrawString(L"Verify system clock, registry ACL security, full login dry-run, and live logs",
                        -1, &fSub, Gdiplus::PointF(cx, S(44)), &brSecondary);

                    // Health Card
                    Gdiplus::RectF hCard(cx, S(70), cw, S(148));
                    FillRoundedRect(g, hCard, S(10), pal.card);
                    DrawRoundedRect(g, hCard, S(10), pal.cardBorder, S(1.0f));
                    g.DrawString(L"SYSTEM HEALTH & SECURITY", -1, &fLabel, Gdiplus::PointF(hCard.X + S(16), hCard.Y + S(12)), &brMuted);

                    SYSTEMTIME lt = {}, ut = {};
                    GetLocalTime(&lt); GetSystemTime(&ut);
                    wchar_t timeBuf[128];
                    swprintf_s(timeBuf, L"Local: %04d-%02d-%02d %02d:%02d:%02d   |   UTC: %02d:%02d:%02d",
                        lt.wYear, lt.wMonth, lt.wDay, lt.wHour, lt.wMinute, lt.wSecond, ut.wHour, ut.wMinute, ut.wSecond);
                    g.DrawString(timeBuf, -1, &fBodyBold, Gdiplus::PointF(hCard.X + S(16), hCard.Y + S(36)), &brPrimary);

                    std::wstring svcLine = L"Windows Time (w32time): " + w32TimeStatus +
                        L"   |   Provider & Filter: " + (isInstalled && filterInstalled ? L"Active in System32" : L"Not Installed");
                    g.DrawString(svcLine.c_str(), -1, &fBody, Gdiplus::PointF(hCard.X + S(16), hCard.Y + S(64)), &brSecondary);

                    Gdiplus::RectF aclPill(hCard.X + S(16), hCard.Y + S(98), S(290), S(30));
                    FillRoundedRect(g, aclPill, S(8), regHardened ? pal.greenBg : pal.amberBg);
                    Gdiplus::SolidBrush brAcl(regHardened ? pal.greenText : pal.amberText);
                    g.DrawString(regHardened
                        ? L"\x2713  Secret Registry ACL: Protected (SYSTEM + Admins)"
                        : L"!  Secret Registry ACL: Unrestricted (Harden recommended)",
                        -1, &fPill, aclPill, &sfCenter, &brAcl);

                    drawButton(HIT_DIAG_HARDEN, Gdiplus::RectF(aclPill.X + aclPill.Width + S(12), hCard.Y + S(96), S(140), S(34)),
                        regHardened ? L"Re-Apply ACL" : L"Harden Now", true, !regHardened, false);

                    // Login Dry-Run Card
                    Gdiplus::RectF dCard(cx, S(230), cw, S(152));
                    FillRoundedRect(g, dCard, S(10), pal.card);
                    DrawRoundedRect(g, dCard, S(10), pal.cardBorder, S(1.0f));
                    g.DrawString(L"LOGIN DRY-RUN TEST (LOCAL PASSWORD + TOTP)", -1, &fLabel,
                        Gdiplus::PointF(dCard.X + S(16), dCard.Y + S(12)), &brMuted);

                    std::wstring diagUser = (diagUserIdx >= 0 && diagUserIdx < static_cast<int>(users.size()))
                        ? users[diagUserIdx].username : L"(None)";
                    drawDropdown(HIT_DIAG_USER_DROP, Gdiplus::RectF(cx + S(16), S(266), S(175), S(34)), diagUser, !users.empty());

                    Gdiplus::RectF pwBox(cx + S(201), S(266), S(175), S(34));
                    FillRoundedRect(g, pwBox, S(7), pal.input);
                    DrawRoundedRect(g, pwBox, S(7), pal.cardBorder, S(1.0f));

                    Gdiplus::RectF otpBox(cx + S(386), S(266), S(130), S(34));
                    FillRoundedRect(g, otpBox, S(7), pal.input);
                    DrawRoundedRect(g, otpBox, S(7), pal.cardBorder, S(1.0f));

                    drawButton(HIT_DIAG_TEST, Gdiplus::RectF(cx + S(526), S(266), S(120), S(34)),
                        L"Test Login", !users.empty(), true, false);

                    if (diagDryRunRan)
                    {
                        Gdiplus::SolidBrush brRes(diagDryRunOk ? pal.greenText : pal.dangerText);
                        g.DrawString(diagDryRunResult.c_str(), -1, &fBodyBold,
                            Gdiplus::RectF(cx + S(16), S(314), cw - S(32), S(54)), &sfLeft, &brRes);
                    }
                    else
                    {
                        g.DrawString(L"Enter Windows account password and current TOTP code to test without locking.",
                            -1, &fSub, Gdiplus::RectF(cx + S(16), S(314), cw - S(32), S(40)), &sfLeft, &brMuted);
                    }

                    // Log Viewer Card
                    Gdiplus::RectF lCard(cx, S(394), cw, S(238));
                    FillRoundedRect(g, lCard, S(10), pal.card);
                    DrawRoundedRect(g, lCard, S(10), pal.cardBorder, S(1.0f));
                    g.DrawString(L"RECENT LOG LINES (C:\\totp-credential-provider.log)", -1, &fLabel,
                        Gdiplus::PointF(lCard.X + S(16), lCard.Y + S(16)), &brMuted);

                    drawButton(HIT_DIAG_LOG_REFRESH, Gdiplus::RectF(lCard.X + lCard.Width - S(296), lCard.Y + S(10), S(86), S(28)), L"Refresh", true, false, false);
                    drawButton(HIT_DIAG_LOG_OPEN,    Gdiplus::RectF(lCard.X + lCard.Width - S(200), lCard.Y + S(10), S(92), S(28)), L"Open Log", true, false, false);
                    drawButton(HIT_DIAG_LOG_CLEAR,   Gdiplus::RectF(lCard.X + lCard.Width - S(98),  lCard.Y + S(10), S(84), S(28)), L"Clear", true, false, true);

                    Gdiplus::RectF logBox(lCard.X + S(16), lCard.Y + S(46), lCard.Width - S(32), lCard.Height - S(60));
                    FillRoundedRect(g, logBox, S(8), pal.input);
                    DrawRoundedRect(g, logBox, S(8), pal.cardBorder, S(1.0f));

                    if (logLines.empty())
                    {
                        g.DrawString(L"No log entries found. Enable Debug Logging in Setup & Settings to record events.",
                            -1, &fSub, logBox, &sfCenter, &brMuted);
                    }
                    else
                    {
                        float ly = logBox.Y + S(8);
                        for (const auto& ln : logLines)
                        {
                            g.DrawString(ln.c_str(), -1, &fLog,
                                Gdiplus::RectF(logBox.X + S(10), ly, logBox.Width - S(20), S(16)), &sfLeft, &brSecondary);
                            ly += S(16.5f);
                        }
                    }
                }

                // Footer Status
                if (!statusText.empty())
                {
                    Gdiplus::Color sc = statusError ? pal.dangerText
                        : (statusSuccess ? pal.greenText : pal.textSecondary);
                    Gdiplus::SolidBrush brSt(sc);
                    std::wstring pfx = statusError ? L"\x2717  " : (statusSuccess ? L"\x2713  " : L"");
                    g.DrawString((pfx + statusText).c_str(), -1, &fSub,
                        Gdiplus::RectF(cx, static_cast<float>(height) - S(34), cw, S(24)), &sfLeft, &brSt);
                }
            }

            BitBlt(hdcWin, 0, 0, width, height, memDC, 0, 0, SRCCOPY);
            SelectObject(memDC, oldBmp);
            DeleteObject(memBmp);
            DeleteDC(memDC);
        }

        int HitTest(int x, int y) const
        {
            float fx = static_cast<float>(x), fy = static_cast<float>(y);
            for (const auto& hr : hitRects)
                if (hr.enabled && hr.rect.Contains(fx, fy))
                    return hr.id;
            return HIT_NONE;
        }
    };

    LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
    {
        auto* app = reinterpret_cast<ManagerApp*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

        switch (msg)
        {
        case WM_CREATE:
        {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            app = reinterpret_cast<ManagerApp*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));
            app->hwnd = hwnd;

            DWORD cornerPref = 2 /*DWMWCP_ROUND*/;
            DwmSetWindowAttribute(hwnd, 33 /*DWMWA_WINDOW_CORNER_PREFERENCE*/, &cornerPref, sizeof(cornerPref));

            auto mkEdit = [&](int id, DWORD extra = 0) {
                return CreateWindowExW(0, L"EDIT", L"",
                    WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL | extra,
                    0, 0, 100, 20, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                    cs->hInstance, nullptr);
            };
            app->hEditIssuer    = mkEdit(IDC_EDIT_ISSUER);
            app->hEditLoginText = mkEdit(IDC_EDIT_LOGINTEXT);
            app->hEditLblUser   = mkEdit(IDC_EDIT_LBL_USER);
            app->hEditLblPass   = mkEdit(IDC_EDIT_LBL_PASS);
            app->hEditLblOtp    = mkEdit(IDC_EDIT_LBL_OTP);
            app->hEditVerifyOtp = mkEdit(IDC_EDIT_VERIFY_OTP);
            app->hEditDiagPass  = mkEdit(IDC_EDIT_DIAG_PASS, ES_PASSWORD);
            app->hEditDiagOtp   = mkEdit(IDC_EDIT_DIAG_OTP);

            app->ApplyTheme();
            app->LoadStateFromSystem();
            app->UpdateEditControls();
            return 0;
        }
        case WM_SETTINGCHANGE:
        {
            if (app && app->themeMode == 0)
                app->ApplyTheme();
            return 0;
        }
        case WM_CTLCOLOREDIT:
        {
            if (app && app->hEditBgBrush)
            {
                HDC hdc = reinterpret_cast<HDC>(wParam);
                SetTextColor(hdc, app->pal.inputTextRgb);
                SetBkColor(hdc, app->pal.inputRgb);
                return reinterpret_cast<LRESULT>(app->hEditBgBrush);
            }
            break;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT:
        {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);
            if (app)
            {
                RECT rc;
                GetClientRect(hwnd, &rc);
                app->Render(hdc, rc.right - rc.left, rc.bottom - rc.top);
            }
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_MOUSEMOVE:
        {
            if (app)
            {
                if (!app->trackingMouse)
                {
                    TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
                    TrackMouseEvent(&tme);
                    app->trackingMouse = true;
                }
                int id = app->HitTest(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam));
                if (id != app->hotId) { app->hotId = id; InvalidateRect(hwnd, nullptr, FALSE); }
            }
            return 0;
        }
        case WM_MOUSELEAVE:
        {
            if (app)
            {
                app->trackingMouse = false;
                if (app->hotId != HIT_NONE || app->pressedId != HIT_NONE)
                {
                    app->hotId = HIT_NONE; app->pressedId = HIT_NONE;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            }
            return 0;
        }
        case WM_SETCURSOR:
        {
            if (app && LOWORD(lParam) == HTCLIENT && reinterpret_cast<HWND>(wParam) == hwnd)
            {
                SetCursor(LoadCursorW(nullptr, app->hotId != HIT_NONE ? IDC_HAND : IDC_ARROW));
                return TRUE;
            }
            break;
        }
        case WM_LBUTTONDOWN:
        {
            if (app)
            {
                int id = app->HitTest(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam));
                app->pressedId = id;
                if (id != HIT_NONE) { SetFocus(hwnd); InvalidateRect(hwnd, nullptr, FALSE); }
            }
            return 0;
        }
        case WM_LBUTTONUP:
        {
            if (app)
            {
                int id = app->HitTest(GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam));
                int pressed = app->pressedId;
                app->pressedId = HIT_NONE;
                InvalidateRect(hwnd, nullptr, FALSE);
                if (id != HIT_NONE && id == pressed) app->OnClick(id);
            }
            return 0;
        }
        case WM_DPICHANGED:
        {
            if (app)
            {
                app->dpiScale = static_cast<float>(HIWORD(wParam)) / 96.0f;
                const RECT* prc = reinterpret_cast<const RECT*>(lParam);
                SetWindowPos(hwnd, nullptr, prc->left, prc->top,
                    prc->right - prc->left, prc->bottom - prc->top, SWP_NOZORDER | SWP_NOACTIVATE);
                app->UpdateEditControls();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        case WM_DESTROY:
        {
            if (app)
            {
                app->ClearSensitiveMemory();
                app->previewBmp.reset();
                if (app->hEditFont) { DeleteObject(app->hEditFont); app->hEditFont = nullptr; }
                if (app->hEditBgBrush) { DeleteObject(app->hEditBgBrush); app->hEditBgBrush = nullptr; }
            }
            PostQuitMessage(0);
            return 0;
        }
        }
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow)
{
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

    Gdiplus::GdiplusStartupInput gdipInput;
    ULONG_PTR gdipToken = 0;
    Gdiplus::GdiplusStartup(&gdipToken, &gdipInput, nullptr);

    {
        WNDCLASSEXW wc = { sizeof(wc) };
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = WndProc;
        wc.hInstance = hInstance;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.lpszClassName = L"TOTPManagerWndClass";
        RegisterClassExW(&wc);

        ManagerApp app;
        HDC screenDC = GetDC(nullptr);
        int dpi = GetDeviceCaps(screenDC, LOGPIXELSX);
        ReleaseDC(nullptr, screenDC);
        app.dpiScale = (dpi > 0) ? static_cast<float>(dpi) / 96.0f : 1.0f;

        DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
        RECT rc = { 0, 0, static_cast<LONG>(BASE_W * app.dpiScale), static_cast<LONG>(BASE_H * app.dpiScale) };
        AdjustWindowRectEx(&rc, style, FALSE, 0);

        int winW = rc.right - rc.left, winH = rc.bottom - rc.top;
        int posX = (GetSystemMetrics(SM_CXSCREEN) - winW) / 2;
        int posY = (GetSystemMetrics(SM_CYSCREEN) - winH) / 2;

        HWND hwnd = CreateWindowExW(
            0, wc.lpszClassName, L"TOTP Credential Provider Manager", style,
            posX, posY, winW, winH, nullptr, nullptr, hInstance, &app);

        if (hwnd)
        {
            ShowWindow(hwnd, nCmdShow);
            UpdateWindow(hwnd);

            MSG msg;
            while (GetMessageW(&msg, nullptr, 0, 0))
            {
                if (!IsDialogMessageW(hwnd, &msg))
                {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }
    }

    Gdiplus::GdiplusShutdown(gdipToken);
    CoUninitialize();
    return 0;
}
