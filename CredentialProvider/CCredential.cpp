/* TOTP Credential Provider
 * CCredential.cpp — Credential tile implementation
 *
 * This is the core login flow:
 *
 * FIRST LOGIN (no TOTP secret stored):
 *   1. User enters username + password → Submit
 *   2. Connect() detects no TOTP secret → generates secret + QR code
 *   3. GetSerialization() shows enrollment screen (QR + OTP input)
 *   4. User scans QR, enters OTP → Submit
 *   5. Connect() validates OTP → stores secret → marks enrolled
 *   6. GetSerialization() packs Kerberos credentials → login
 *
 * SUBSEQUENT LOGINS (TOTP secret exists):
 *   1. User enters username + password → Submit
 *   2. GetSerialization() shows OTP screen
 *   3. User enters OTP → Submit
 *   4. Connect() validates OTP against stored secret
 *   5. GetSerialization() packs Kerberos credentials → login
 *
 * Copyright 2026 — Apache License, Version 2.0
 */

#ifndef WIN32_NO_STATUS
#include <ntstatus.h>
#define WIN32_NO_STATUS
#endif

#include "CCredential.h"
#include "Logger.h"
#include "resource.h"
#include "guid.h"

#include <string>
#include <algorithm>
#include <thread>
#include <sstream>
#include <iomanip>
#include <sddl.h>

#pragma comment(lib, "wtsapi32.lib")

using namespace std;

namespace
{
    wstring GetLocalComputerName()
    {
        wchar_t compName[MAX_COMPUTERNAME_LENGTH + 1] = { 0 };
        DWORD compLen = ARRAYSIZE(compName);
        if (GetComputerNameW(compName, &compLen) && compLen > 0)
            return wstring(compName, compLen);
        return L"";
    }

    wstring TrimWhitespace(const wstring& s)
    {
        size_t start = s.find_first_not_of(L" \t\r\n");
        if (start == wstring::npos) return L"";
        size_t end = s.find_last_not_of(L" \t\r\n");
        return s.substr(start, end - start + 1);
    }

    void ResolveDomainAndUsername(
        const wstring& rawUsername,
        const wstring& defaultDomain,
        wstring& outDomain,
        wstring& outUsername)
    {
        wstring user = TrimWhitespace(rawUsername);
        size_t slashPos = user.find(L'\\');
        if (slashPos != wstring::npos)
        {
            outDomain = user.substr(0, slashPos);
            outUsername = user.substr(slashPos + 1);
            if (outDomain.empty() || outDomain == L".")
                outDomain = GetLocalComputerName();
            return;
        }

        // UPN format (user@domain): LSASS expects empty LogonDomainName
        if (user.find(L'@') != wstring::npos)
        {
            outDomain = L"";
            outUsername = user;
            return;
        }

        // Plain username: use configured/session domain, or local computer name
        outUsername = user;
        outDomain = TrimWhitespace(defaultDomain);
        if (outDomain.empty() || outDomain == L".")
            outDomain = GetLocalComputerName();
    }
}

// ---------------------------------------------------------------------------
// Constructor / Destructor
// ---------------------------------------------------------------------------
CCredential::CCredential(std::shared_ptr<Configuration> c) :
    _config(c), _authSuccess(false), _hQRBitmap(nullptr)
{
    _cRef = 1;
    _pCredProvCredentialEvents = nullptr;

    DllAddRef();

    ZERO(_rgCredProvFieldDescriptors);
    ZERO(_rgFieldStatePairs);
    ZERO(_rgFieldStrings);
}

CCredential::~CCredential()
{
    // Clean up field strings
    for (int i = 0; i < FID_NUM_FIELDS; i++)
    {
        if (_rgFieldStrings[i])
        {
            CoTaskMemFree(_rgFieldStrings[i]);
            _rgFieldStrings[i] = nullptr;
        }
    }

    // Clean up QR bitmap
    if (_hQRBitmap)
    {
        DeleteObject(_hQRBitmap);
        _hQRBitmap = nullptr;
    }

    DllRelease();
}

// ---------------------------------------------------------------------------
// Initialize — Set up fields from provider
// ---------------------------------------------------------------------------
HRESULT CCredential::Initialize(
    __in const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR* rgcpfd,
    __in const FIELD_STATE_PAIR* rgfsp,
    __in_opt PWSTR user_name,
    __in_opt PWSTR domain_name,
    __in_opt PWSTR password)
{
    DebugPrint(__FUNCTION__);
    HRESULT hr = S_OK;

    const FIELD_STATE_PAIR* initialFsp = rgfsp;

    if (NOT_EMPTY(user_name))
        _config->credential.username = wstring(user_name);
    if (NOT_EMPTY(domain_name))
        _config->credential.domain = wstring(domain_name);

    if (NOT_EMPTY(password))
    {
        _config->credential.password = wstring(password);
        SecureZeroMemory(password, wcslen(password) * sizeof(wchar_t));

        // We already have the password (from RDP/NLA), so skip the first step!
        wstring cleanUser = GetCleanUsername();
        wstring userSID = SecretStore::GetUserSID(cleanUser);

        if (!userSID.empty() && SecretStore::IsEnrolled(userSID))
        {
            DebugPrint("RDP Login: User enrolled — starting directly in OTP step");
            _config->isSecondStep = true;
            initialFsp = s_rgScenarioOTPStep;
        }
        else
        {
            DebugPrint("RDP Login: User not enrolled and not excluded. Blocking login.");
            _config->isSecondStep = false;
        }
    }

    for (DWORD i = 0; SUCCEEDED(hr) && i < FID_NUM_FIELDS; i++)
    {
        _rgFieldStatePairs[i] = initialFsp[i];
        hr = FieldDescriptorCopy(rgcpfd[i], &_rgCredProvFieldDescriptors[i]);
        if (FAILED(hr)) break;

        // Initialize string values
        switch (i)
        {
        case FID_LARGE_TEXT:
            hr = SHStrDupW(_config->loginText.c_str(), &_rgFieldStrings[i]);
            break;
        case FID_SMALL_TEXT:
            if (_config->isSecondStep)
            {
                hr = SHStrDupW(L"Enter the code from your authenticator app.", &_rgFieldStrings[i]);
            }
            else
            {
                hr = SHStrDupW(L"", &_rgFieldStrings[i]);
            }
            break;
        case FID_USERNAME:
            hr = SHStrDupW(_config->credential.username.c_str(), &_rgFieldStrings[i]);
            break;
        default:
            hr = SHStrDupW(L"", &_rgFieldStrings[i]);
            break;
        }
    }

    return hr;
}

// ---------------------------------------------------------------------------
// Advise / UnAdvise
// ---------------------------------------------------------------------------
HRESULT CCredential::Advise(__in ICredentialProviderCredentialEvents* pcpce)
{
    if (_pCredProvCredentialEvents)
        _pCredProvCredentialEvents->Release();
    _pCredProvCredentialEvents = pcpce;
    _pCredProvCredentialEvents->AddRef();
    return S_OK;
}

HRESULT CCredential::UnAdvise()
{
    if (_pCredProvCredentialEvents)
        _pCredProvCredentialEvents->Release();
    _pCredProvCredentialEvents = nullptr;
    return S_OK;
}

// ---------------------------------------------------------------------------
// SetSelected / SetDeselected
// ---------------------------------------------------------------------------
HRESULT CCredential::SetSelected(__out BOOL* pbAutoLogon)
{
    DebugPrint(__FUNCTION__);
    *pbAutoLogon = FALSE;

    if (_config->doAutoLogon)
    {
        *pbAutoLogon = TRUE;
        _config->doAutoLogon = false;
    }

    return S_OK;
}

HRESULT CCredential::SetDeselected()
{
    DebugPrint(__FUNCTION__);

    // Clear sensitive fields
    for (int i = 0; i < FID_NUM_FIELDS; i++)
    {
        if (_rgCredProvFieldDescriptors[i].cpft == CPFT_PASSWORD_TEXT ||
            _rgCredProvFieldDescriptors[i].cpft == CPFT_EDIT_TEXT)
        {
            if (_rgFieldStrings[i])
            {
                size_t len = wcslen(_rgFieldStrings[i]);
                SecureZeroMemory(_rgFieldStrings[i], len * sizeof(wchar_t));
            }
            if (_pCredProvCredentialEvents)
                _pCredProvCredentialEvents->SetFieldString(this, i, L"");
        }
    }

    // Reset state
    _config->isSecondStep = false;
    _authSuccess = false;

    return S_OK;
}

// ---------------------------------------------------------------------------
// GetFieldState / GetStringValue / GetBitmapValue
// ---------------------------------------------------------------------------
HRESULT CCredential::GetFieldState(
    __in DWORD dwFieldID,
    __out CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
    __out CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis)
{
    if (dwFieldID < FID_NUM_FIELDS && pcpfs && pcpfis)
    {
        *pcpfs = _rgFieldStatePairs[dwFieldID].cpfs;
        *pcpfis = _rgFieldStatePairs[dwFieldID].cpfis;
        return S_OK;
    }
    return E_INVALIDARG;
}

HRESULT CCredential::GetStringValue(
    __in DWORD dwFieldID,
    __deref_out PWSTR* ppwsz)
{
    if (dwFieldID < FID_NUM_FIELDS && ppwsz)
        return SHStrDupW(_rgFieldStrings[dwFieldID], ppwsz);
    return E_INVALIDARG;
}

HRESULT CCredential::GetBitmapValue(
    __in DWORD dwFieldID,
    __out HBITMAP* phbmp)
{
    DebugPrint(__FUNCTION__);
    HRESULT hr = E_INVALIDARG;

    if (dwFieldID == FID_LOGO && phbmp)
    {
        // Load custom bitmap or default tile
        HBITMAP hbmp = nullptr;
        if (!_config->bitmapPath.empty())
        {
            DWORD attrib = GetFileAttributesW(_config->bitmapPath.c_str());
            if (attrib != INVALID_FILE_ATTRIBUTES)
            {
                hbmp = (HBITMAP)LoadImageW(nullptr, _config->bitmapPath.c_str(),
<<<<<<< HEAD
                    IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE | LR_CREATEDIBSECTION);
                if (hbmp)
                    DebugPrint(L"Loaded custom tile bitmap: " + _config->bitmapPath);
                else
                    DebugPrint(L"Failed to load custom tile bitmap (falling back to default): " + _config->bitmapPath);
            }
            else
            {
                DebugPrint(L"Custom tile bitmap not found (falling back to default): " + _config->bitmapPath);
            }
=======
                    IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE);
            }
        }
        if (!hbmp)
            hbmp = LoadBitmap(HINST_THISDLL, MAKEINTRESOURCE(IDB_TILE_IMAGE));

        if (hbmp)
        {
            *phbmp = hbmp;
            hr = S_OK;
        }
        else
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
>>>>>>> 29f374cf8f9aeb408fcb963f86d09075ff379ca1
        }
        if (!hbmp)
            hbmp = LoadBitmap(HINST_THISDLL, MAKEINTRESOURCE(IDB_TILE_IMAGE));

        if (hbmp)
        {
            *phbmp = hbmp;
            hr = S_OK;
        }
        else
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
        }
    }
    else
    {
        hr = E_INVALIDARG;
    }

    return hr;
}

HRESULT CCredential::GetSubmitButtonValue(
    __in DWORD dwFieldID,
    __out DWORD* pdwAdjacentTo)
{
    if (FID_SUBMIT_BUTTON == dwFieldID && pdwAdjacentTo)
    {
        // Place submit button next to OTP field if in OTP/enrollment step,
        // otherwise next to password field
        if (_config->isSecondStep)
            *pdwAdjacentTo = FID_OTP;
        else
            *pdwAdjacentTo = FID_LDAP_PASS;
        return S_OK;
    }
    return E_INVALIDARG;
}

// ---------------------------------------------------------------------------
// SetStringValue — Called on each keystroke
// ---------------------------------------------------------------------------
HRESULT CCredential::SetStringValue(
    __in DWORD dwFieldID,
    __in PCWSTR pwz)
{
    if (dwFieldID < FID_NUM_FIELDS &&
        (_rgCredProvFieldDescriptors[dwFieldID].cpft == CPFT_EDIT_TEXT ||
         _rgCredProvFieldDescriptors[dwFieldID].cpft == CPFT_PASSWORD_TEXT))
    {
        PWSTR* ppwszStored = &_rgFieldStrings[dwFieldID];
        CoTaskMemFree(*ppwszStored);
        return SHStrDupW(pwz, ppwszStored);
    }
    return E_INVALIDARG;
}

// Unused control handlers
HRESULT CCredential::GetCheckboxValue(DWORD, BOOL* pb, PWSTR* pp) { *pb = FALSE; return S_OK; }
HRESULT CCredential::GetComboBoxValueCount(DWORD, DWORD* pc, DWORD* pd) { *pc = 0; *pd = 0; return E_INVALIDARG; }
HRESULT CCredential::GetComboBoxValueAt(DWORD, DWORD, PWSTR*) { return E_INVALIDARG; }
HRESULT CCredential::SetCheckboxValue(DWORD, BOOL) { return S_OK; }
HRESULT CCredential::SetComboBoxSelectedValue(DWORD, DWORD) { return E_INVALIDARG; }
HRESULT CCredential::CommandLinkClicked(DWORD) { return E_INVALIDARG; }

// ---------------------------------------------------------------------------
// ReadFieldValues — Copy field string values into config
// ---------------------------------------------------------------------------
void CCredential::ReadFieldValues()
{
    if (_rgFieldStrings[FID_USERNAME] && wcslen(_rgFieldStrings[FID_USERNAME]) > 0)
        _config->credential.username = _rgFieldStrings[FID_USERNAME];

    if (!_config->isSecondStep)
    {
        _config->credential.password = _rgFieldStrings[FID_LDAP_PASS]
            ? wstring(_rgFieldStrings[FID_LDAP_PASS])
            : L"";
    }
    else
    {
        _config->credential.otp = _rgFieldStrings[FID_OTP]
            ? wstring(_rgFieldStrings[FID_OTP])
            : L"";
    }
}

// ---------------------------------------------------------------------------
// GetCleanUsername — Strip domain prefix if present
// ---------------------------------------------------------------------------
wstring CCredential::GetCleanUsername()
{
    wstring clean = TrimWhitespace(_config->credential.username);

    // Remove domain\ prefix
    size_t pos = clean.find(L'\\');
    if (pos != wstring::npos)
        clean = clean.substr(pos + 1);

    // Remove @domain suffix
    pos = clean.find(L'@');
    if (pos != wstring::npos)
        clean = clean.substr(0, pos);

    return TrimWhitespace(clean);
}

// ---------------------------------------------------------------------------
// SetScenario — Switch the UI to a different scenario
// ---------------------------------------------------------------------------
void CCredential::SetScenario(TOTP_SCENARIO scenario)
{
    const FIELD_STATE_PAIR* fsp = nullptr;

    switch (scenario)
    {
    case TOTP_SCENARIO::LOGON_PASSWORD_FIRST:
        fsp = s_rgScenarioLogonPasswordFirst;
        break;
    case TOTP_SCENARIO::UNLOCK_PASSWORD:
        fsp = s_rgScenarioUnlockPassword;
        break;
    case TOTP_SCENARIO::OTP_STEP:
        fsp = s_rgScenarioOTPStep;
        break;

    default:
        return;
    }

    SetFieldStatePairBatch(fsp);
}

void CCredential::SetFieldStatePairBatch(const FIELD_STATE_PAIR* pFSP)
{
    for (DWORD i = 0; i < FID_NUM_FIELDS; i++)
    {
        _rgFieldStatePairs[i] = pFSP[i];
        if (_pCredProvCredentialEvents)
        {
            _pCredProvCredentialEvents->SetFieldState(this, i, pFSP[i].cpfs);
            _pCredProvCredentialEvents->SetFieldInteractiveState(this, i, pFSP[i].cpfis);
        }
    }
}

void CCredential::ShowErrorMessage(const std::wstring& message)
{
    if (_config->provider.status_icon)
        *_config->provider.status_icon = CPSI_ERROR;
    if (_config->provider.status_text)
        SHStrDupW(message.c_str(), _config->provider.status_text);
}

// ---------------------------------------------------------------------------
// Connect — Called BEFORE GetSerialization when submit is pressed.
//           This is where we do OTP validation.
// ---------------------------------------------------------------------------
HRESULT CCredential::Connect(__in IQueryContinueWithStatus* pqcws)
{
    DebugPrint(__FUNCTION__);
    UNREFERENCED_PARAMETER(pqcws);

    // Read current field values
    ReadFieldValues();

    wstring username = _config->credential.username;

    // Check for excluded account
    if (_config->IsAccountExcluded(username, _config->credential.domain))
    {
        DebugPrint("Excluded account — skipping TOTP");
        _authSuccess = true;
        return S_OK;
    }

    // --- OTP STEP (second press of Submit) ---
    if (_config->isSecondStep)
    {
        wstring otp = _config->credential.otp;
        if (otp.empty())
        {
            DebugPrint("OTP field is empty");
            _authSuccess = false;
            return S_OK;
        }

        // Get user SID
        wstring cleanUser = GetCleanUsername();
        wstring userSID = SecretStore::GetUserSID(cleanUser);
        if (userSID.empty())
        {
            DebugPrint("Could not resolve user SID");
            _authSuccess = false;
            return S_OK;
        }

        vector<uint8_t> secret = SecretStore::GetSecret(userSID);
<<<<<<< HEAD
=======

        if (secret.empty())
        {
            DebugPrint("No TOTP secret available for validation");
            _authSuccess = false;
            return S_OK;
        }
>>>>>>> 29f374cf8f9aeb408fcb963f86d09075ff379ca1

        // Convert OTP to UTF-8
        string otpStr = TOTPEngine::WideToUTF8(TrimWhitespace(otp));

        // 1. Validate against TOTP secret
        bool valid = false;
        if (!secret.empty())
        {
            valid = TOTPEngine::ValidateCode(
                secret,
                otpStr,
                _config->totpDigits,
                _config->totpPeriod,
                _config->totpWindow
            );
        }

        if (valid)
        {
            DebugPrint("TOTP validation successful!");
            _authSuccess = true;
<<<<<<< HEAD
        }
        else if (SecretStore::ValidateAndConsumeBackupCode(userSID, otpStr))
        {
            // 2. Fallback: optional single-use backup code
            DebugPrint("Backup code validation successful (single-use code consumed)!");
            _authSuccess = true;
=======


>>>>>>> 29f374cf8f9aeb408fcb963f86d09075ff379ca1
        }
        else
        {
            DebugPrint("TOTP and backup code validation failed");
            _authSuccess = false;
        }

        return S_OK;
    }

    // --- FIRST STEP (password entered, need to check TOTP setup) ---
    _step1Error.clear();
    wstring cleanUser = GetCleanUsername();
    wstring userSID = SecretStore::GetUserSID(cleanUser);

    if (!userSID.empty() && (SecretStore::IsEnrolled(userSID) || SecretStore::GetBackupCodeCount(userSID) > 0))
    {
<<<<<<< HEAD
        if (_config->verifyPasswordFirst)
        {
            wstring resolvedDomain, resolvedUser;
            ResolveDomainAndUsername(
                _config->credential.username,
                _config->credential.domain,
                resolvedDomain,
                resolvedUser);

            HANDLE hToken = nullptr;
            BOOL pwOk = LogonUserW(
                resolvedUser.c_str(),
                resolvedDomain.empty() ? nullptr : resolvedDomain.c_str(),
                _config->credential.password.c_str(),
                LOGON32_LOGON_NETWORK,
                LOGON32_PROVIDER_DEFAULT,
                &hToken);

            DWORD err = pwOk ? 0 : GetLastError();
            if (!pwOk && err == ERROR_LOGON_TYPE_NOT_GRANTED)
            {
                pwOk = LogonUserW(
                    resolvedUser.c_str(),
                    resolvedDomain.empty() ? nullptr : resolvedDomain.c_str(),
                    _config->credential.password.c_str(),
                    LOGON32_LOGON_INTERACTIVE,
                    LOGON32_PROVIDER_DEFAULT,
                    &hToken);
                err = pwOk ? 0 : GetLastError();
            }

            if (pwOk)
            {
                if (hToken) CloseHandle(hToken);
                DebugPrint("Step 1 password verified — switching to OTP step");
                _config->isSecondStep = true;
            }
            else if (err == ERROR_LOGON_FAILURE ||
                     err == ERROR_ACCOUNT_DISABLED ||
                     err == ERROR_ACCOUNT_LOCKED_OUT ||
                     err == ERROR_PASSWORD_EXPIRED ||
                     err == ERROR_ACCOUNT_RESTRICTION)
            {
                DebugPrint("Step 1 password pre-check failed (Win32 error: " + std::to_string(err) + ")");
                _authSuccess = false;
                _config->isSecondStep = false;

                if (err == ERROR_ACCOUNT_LOCKED_OUT)
                    _step1Error = L"This account is currently locked out.";
                else if (err == ERROR_ACCOUNT_DISABLED)
                    _step1Error = L"This account is disabled.";
                else if (err == ERROR_PASSWORD_EXPIRED)
                    _step1Error = L"Your password has expired.";
                else
                    _step1Error = L"The user name or password is incorrect. Please try again.";
            }
            else
            {
                // Non-credential error (e.g., DC unreachable for cached domain logon) — fall back to LSASS at final step
                DebugPrint("Step 1 LogonUserW returned non-fatal error " + std::to_string(err) + " — continuing to OTP step");
                _config->isSecondStep = true;
            }
        }
        else
        {
            // User is enrolled — move to OTP step
            DebugPrint("User is enrolled — switching to OTP step");
            _config->isSecondStep = true;
        }
=======
        // User is enrolled — move to OTP step
        DebugPrint("User is enrolled — switching to OTP step");
        _config->isSecondStep = true;

>>>>>>> 29f374cf8f9aeb408fcb963f86d09075ff379ca1
    }
    else
    {
        // User NOT enrolled — Block login!
        DebugPrint("User not enrolled — blocking login");
        _authSuccess = false;
<<<<<<< HEAD
        _step1Error = L"TOTP is required but not configured for this account. Run TOTPManager.exe as administrator to enroll.";
=======
        
        // Show error message
        if (_config->provider.status_icon)
            *_config->provider.status_icon = CPSI_ERROR;
        if (_config->provider.status_text)
            SHStrDupW(L"TOTP is required but not configured for this account. Please run TOTPSetup.exe as administrator to enroll.", _config->provider.status_text);
>>>>>>> 29f374cf8f9aeb408fcb963f86d09075ff379ca1
    }

    // Delay briefly to prevent LogonUI freezing
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    return S_OK;
}

HRESULT CCredential::Disconnect()
{
    return E_NOTIMPL;
}

// ---------------------------------------------------------------------------
// GetSerialization — Called after Connect(). Either:
//   1. Switch to OTP/enrollment screen (CPGSR_NO_CREDENTIAL_NOT_FINISHED)
//   2. Pack credentials and logon (CPGSR_RETURN_CREDENTIAL_FINISHED)
//   3. Show error (CPGSR_NO_CREDENTIAL_NOT_FINISHED)
// ---------------------------------------------------------------------------
HRESULT CCredential::GetSerialization(
    __out CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
    __out CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
    __deref_out_opt PWSTR* ppwszOptionalStatusText,
    __out CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    DebugPrint(__FUNCTION__);
    *pcpgsr = CPGSR_RETURN_NO_CREDENTIAL_FINISHED;

    _config->provider.pcpcs = pcpcs;
    _config->provider.pcpgsr = pcpgsr;
    _config->provider.status_icon = pcpsiOptionalStatusIcon;
    _config->provider.status_text = ppwszOptionalStatusText;

    HRESULT hr = E_FAIL;

    // --- AUTH SUCCESS: Pack Kerberos credentials and logon ---
    if (_authSuccess)
    {
        DebugPrint("Packing Kerberos credentials for logon");
        _authSuccess = false;

        // Resolve domain and username (handles DOMAIN\user, .\user, UPN, and local accounts)
        wstring username;
        wstring domain;
        ResolveDomainAndUsername(
            _config->credential.username,
            _config->credential.domain,
            domain,
            username);

        wstring password = _config->credential.password;

        DebugPrint(L"Logon target — domain: '" + domain + L"', username: '" + username + L"'");

        PWSTR pwzDomain = const_cast<LPWSTR>(domain.c_str());
        PWSTR pwzUsername = const_cast<LPWSTR>(username.c_str());
        PWSTR pwzProtectedPassword = nullptr;
        PWSTR pwzPassToPack = const_cast<LPWSTR>(password.c_str());

        if (!password.empty())
        {
            HRESULT hrProtect = ProtectIfNecessaryAndCopyPassword(
                password.c_str(), _config->provider.cpu, &pwzProtectedPassword);
            if (SUCCEEDED(hrProtect) && pwzProtectedPassword)
            {
                pwzPassToPack = pwzProtectedPassword;
            }
            else
            {
                DebugPrint("ProtectIfNecessaryAndCopyPassword failed; falling back to raw password");
                Logger::Get().Log(hrProtect);
            }
        }

        KERB_INTERACTIVE_UNLOCK_LOGON kiul;
        ZeroMemory(&kiul, sizeof(kiul));

        hr = KerbInteractiveUnlockLogonInit(
            pwzDomain, pwzUsername, pwzPassToPack,
            _config->provider.cpu, &kiul);

        if (SUCCEEDED(hr))
        {
            hr = KerbInteractiveUnlockLogonPack(kiul,
                &pcpcs->rgbSerialization, &pcpcs->cbSerialization);

            if (SUCCEEDED(hr))
            {
                ULONG authPackage = 0;
                hr = RetrieveNegotiateAuthPackage(&authPackage);
                if (SUCCEEDED(hr))
                {
                    pcpcs->ulAuthenticationPackage = authPackage;
                    pcpcs->clsidCredentialProvider = CLSID_TOTPCredentialProvider;
                    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
                }
                else
                {
                    DebugPrint("RetrieveNegotiateAuthPackage failed");
                    Logger::Get().Log(hr);
                }
            }
            else
            {
                DebugPrint("KerbInteractiveUnlockLogonPack failed");
                Logger::Get().Log(hr);
            }
        }
        else
        {
            DebugPrint("KerbInteractiveUnlockLogonInit failed");
            Logger::Get().Log(hr);
        }

        // Clear protected password and plaintext passwords from memory
        if (pwzProtectedPassword)
        {
            SecureZeroMemory(pwzProtectedPassword,
                wcslen(pwzProtectedPassword) * sizeof(wchar_t));
            CoTaskMemFree(pwzProtectedPassword);
            pwzProtectedPassword = nullptr;
        }
        if (!password.empty())
        {
            SecureZeroMemory(&password[0], password.size() * sizeof(wchar_t));
        }
        if (!_config->credential.password.empty())
        {
            SecureZeroMemory(&_config->credential.password[0],
                _config->credential.password.size() * sizeof(wchar_t));
            _config->credential.password.clear();
        }
        _config->credential.otp.clear();

        // Reset state
        _config->isSecondStep = false;

        return hr;
    }



    // --- OTP STEP: Show OTP input ---
    if (_config->isSecondStep && !_authSuccess)
    {
        // Check if we got here from a failed OTP attempt
        wstring otp = _config->credential.otp;
        if (!otp.empty())
        {
            // OTP was entered but validation failed
            DebugPrint("OTP validation failed — showing error");
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
            SHStrDupW(L"Invalid one-time password or backup code. Please try again.",
                ppwszOptionalStatusText);

            // Clear the OTP field for retry
            if (_pCredProvCredentialEvents)
                _pCredProvCredentialEvents->SetFieldString(this, FID_OTP, L"");

            _config->credential.otp = L"";
            *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
            return S_OK;
        }

        DebugPrint("Showing OTP input step");
        _config->clearFields = false;

        // Switch UI to OTP step
        SetScenario(TOTP_SCENARIO::OTP_STEP);

        if (_pCredProvCredentialEvents)
        {
            _pCredProvCredentialEvents->SetFieldString(this, FID_LARGE_TEXT,
                _config->loginText.c_str());

            wstring cleanUser = GetCleanUsername();
            wstring userSID = SecretStore::GetUserSID(cleanUser);
            int backupCount = userSID.empty() ? 0 : SecretStore::GetBackupCodeCount(userSID);
            wstring hint = (backupCount > 0)
                ? L"Enter the code from your authenticator app or a backup code."
                : L"Enter the code from your authenticator app.";
            _pCredProvCredentialEvents->SetFieldString(this, FID_SMALL_TEXT,
                hint.c_str());

            // Clear OTP field
            _pCredProvCredentialEvents->SetFieldString(this, FID_OTP, L"");

            // Move submit button next to OTP
            _pCredProvCredentialEvents->SetFieldSubmitButton(this,
                FID_SUBMIT_BUTTON, FID_OTP);
        }

        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        return S_OK;
    }

    // --- STEP 1 ERROR (bad password or not enrolled) ---
    if (!_authSuccess && !_config->isSecondStep && !_step1Error.empty())
    {
        DebugPrint(L"Step 1 error: " + _step1Error);
        if (pcpsiOptionalStatusIcon)
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
        if (ppwszOptionalStatusText)
            SHStrDupW(_step1Error.c_str(), ppwszOptionalStatusText);
        _step1Error.clear();

        if (!_config->credential.password.empty())
        {
            SecureZeroMemory(&_config->credential.password[0],
                _config->credential.password.size() * sizeof(wchar_t));
            _config->credential.password.clear();
        }
        if (_rgFieldStrings[FID_LDAP_PASS])
        {
            SecureZeroMemory(_rgFieldStrings[FID_LDAP_PASS],
                wcslen(_rgFieldStrings[FID_LDAP_PASS]) * sizeof(wchar_t));
            CoTaskMemFree(_rgFieldStrings[FID_LDAP_PASS]);
            _rgFieldStrings[FID_LDAP_PASS] = nullptr;
            SHStrDupW(L"", &_rgFieldStrings[FID_LDAP_PASS]);
        }
        if (_pCredProvCredentialEvents)
            _pCredProvCredentialEvents->SetFieldString(this, FID_LDAP_PASS, L"");

        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        return S_OK;
    }

    // Unexpected state
    DebugPrint("Unexpected state in GetSerialization");
    *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    return S_OK;
}

// ---------------------------------------------------------------------------
// ReportResult — Handle logon result from LSASS
// ---------------------------------------------------------------------------
HRESULT CCredential::ReportResult(
    __in NTSTATUS ntsStatus,
    __in NTSTATUS ntsSubstatus,
    __deref_out_opt PWSTR* ppwszOptionalStatusText,
    __out CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    DebugPrint(__FUNCTION__);
    if (ppwszOptionalStatusText)
        *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon)
        *pcpsiOptionalStatusIcon = CPSI_NONE;

    if (ntsStatus != 0)
    {
        std::wostringstream oss;
        oss << L"Logon failed — ntsStatus=0x" << std::hex << std::uppercase
            << static_cast<unsigned long>(ntsStatus)
            << L", ntsSubstatus=0x" << static_cast<unsigned long>(ntsSubstatus);
        DebugPrint(oss.str());

        _config->isSecondStep = false;
<<<<<<< HEAD
=======

>>>>>>> 29f374cf8f9aeb408fcb963f86d09075ff379ca1
        _authSuccess = false;

        // Clear cached OTP and password so retries start cleanly
        _config->credential.otp.clear();
        if (!_config->credential.password.empty())
        {
            SecureZeroMemory(&_config->credential.password[0],
                _config->credential.password.size() * sizeof(wchar_t));
            _config->credential.password.clear();
        }

        for (DWORD fid : { (DWORD)FID_LDAP_PASS, (DWORD)FID_OTP })
        {
            if (_rgFieldStrings[fid])
            {
                SecureZeroMemory(_rgFieldStrings[fid],
                    wcslen(_rgFieldStrings[fid]) * sizeof(wchar_t));
                CoTaskMemFree(_rgFieldStrings[fid]);
                _rgFieldStrings[fid] = nullptr;
                SHStrDupW(L"", &_rgFieldStrings[fid]);
            }
            if (_pCredProvCredentialEvents)
                _pCredProvCredentialEvents->SetFieldString(this, fid, L"");
        }

        // Reset UI to initial state
        if (_config->provider.cpu == CPUS_UNLOCK_WORKSTATION)
            SetScenario(TOTP_SCENARIO::UNLOCK_PASSWORD);
        else
            SetScenario(TOTP_SCENARIO::LOGON_PASSWORD_FIRST);

        if (_pCredProvCredentialEvents)
        {
            _pCredProvCredentialEvents->SetFieldSubmitButton(this,
                FID_SUBMIT_BUTTON, FID_LDAP_PASS);
        }
    }

    return S_OK;
}
