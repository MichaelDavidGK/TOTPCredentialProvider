/* TOTP Credential Provider
 * Dll.cpp — COM DLL entry points and class factory
 *
 * Copyright 2026 — Apache License, Version 2.0
 */

#include <windows.h>
#include <shlwapi.h>
#include <fstream>
#include "Dll.h"
#include "guid.h"

#pragma comment(lib, "shlwapi.lib")

static LONG g_cRef = 0;
HINSTANCE g_hinst = nullptr;

// Early logging — respects the release_log registry setting
static bool IsReleaseLogEnabled()
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Classes\\CLSID\\{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}",
        0, KEY_READ, &hKey) != ERROR_SUCCESS)
        return false;

    DWORD val = 0, size = sizeof(DWORD), type = 0;
    LONG res = RegQueryValueExW(hKey, L"release_log", nullptr, &type,
        reinterpret_cast<LPBYTE>(&val), &size);
    RegCloseKey(hKey);
    return (res == ERROR_SUCCESS && type == REG_DWORD && val != 0);
}

static void EarlyLog(const char* msg)
{
    if (!IsReleaseLogEnabled()) return;

    std::ofstream f("C:\\totp-credential-provider.log", std::ios::app);
    if (f.is_open())
    {
        SYSTEMTIME st;
        GetLocalTime(&st);
        char ts[64];
        sprintf_s(ts, "%04d-%02d-%02d %02d:%02d:%02d.%03d",
            st.wYear, st.wMonth, st.wDay,
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
        f << ts << " | [DLL] " << msg << std::endl;
        f.close();
    }
}

extern HRESULT TOTPProvider_CreateInstance(__in REFIID riid, __deref_out void** ppv);

// ---------------------------------------------------------------------------
// CClassFactory — Standard COM class factory
// ---------------------------------------------------------------------------
class CClassFactory : public IClassFactory
{
public:
    CClassFactory() : _cRef(1) {}

    // IUnknown
#pragma warning(disable : 4838)
    IFACEMETHODIMP QueryInterface(__in REFIID riid, __deref_out void** ppv) noexcept
    {
        static const QITAB qit[] =
        {
            QITABENT(CClassFactory, IClassFactory),
            { 0 },
        };
        return QISearch(this, qit, riid, ppv);
    }

    IFACEMETHODIMP_(ULONG) AddRef() noexcept
    {
        return InterlockedIncrement(&_cRef);
    }

    IFACEMETHODIMP_(ULONG) Release() noexcept
    {
        LONG const cRef = InterlockedDecrement(&_cRef);
        if (!cRef)
            delete this;
        return cRef;
    }

    // IClassFactory
    IFACEMETHODIMP CreateInstance(__in IUnknown* pUnkOuter, __in REFIID riid, __deref_out void** ppv)
    {
        HRESULT hr;
        if (!pUnkOuter)
        {
            hr = TOTPProvider_CreateInstance(riid, ppv);
        }
        else
        {
            *ppv = nullptr;
            hr = CLASS_E_NOAGGREGATION;
        }
        return hr;
    }

    IFACEMETHODIMP LockServer(__in BOOL bLock)
    {
        if (bLock) DllAddRef();
        else       DllRelease();
        return S_OK;
    }

private:
    ~CClassFactory() {}
    long _cRef;
};

// ---------------------------------------------------------------------------
// DLL exports
// ---------------------------------------------------------------------------
static HRESULT CClassFactory_CreateInstance(__in REFCLSID rclsid, __in REFIID riid, __deref_out void** ppv)
{
    *ppv = nullptr;
    HRESULT hr;

    if (CLSID_TOTPCredentialProvider == rclsid)
    {
        CClassFactory* pcf = new CClassFactory();
        if (pcf)
        {
            hr = pcf->QueryInterface(riid, ppv);
            pcf->Release();
        }
        else
        {
            hr = E_OUTOFMEMORY;
        }
    }
    else
    {
        hr = CLASS_E_CLASSNOTAVAILABLE;
    }
    return hr;
}

void DllAddRef() noexcept
{
    InterlockedIncrement(&g_cRef);
}

void DllRelease() noexcept
{
    InterlockedDecrement(&g_cRef);
}

STDAPI DllCanUnloadNow()
{
    EarlyLog("DllCanUnloadNow called");
    return (g_cRef > 0) ? S_FALSE : S_OK;
}

STDAPI DllGetClassObject(__in REFCLSID rclsid, __in REFIID riid, __deref_out void** ppv)
{
    EarlyLog("DllGetClassObject called");
    HRESULT hr = CClassFactory_CreateInstance(rclsid, riid, ppv);
    if (FAILED(hr))
        EarlyLog("DllGetClassObject FAILED - CLSID mismatch?");
    else
        EarlyLog("DllGetClassObject succeeded");
    return hr;
}

STDAPI_(BOOL) DllMain(__in HINSTANCE hinstDll, __in DWORD dwReason, __in void*)
{
    switch (dwReason)
    {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hinstDll);
        g_hinst = hinstDll;
        EarlyLog("DllMain: DLL_PROCESS_ATTACH - DLL loaded successfully");
        break;
    case DLL_PROCESS_DETACH:
        EarlyLog("DllMain: DLL_PROCESS_DETACH - DLL unloading");
        break;
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
        break;
    }
    return TRUE;
}
