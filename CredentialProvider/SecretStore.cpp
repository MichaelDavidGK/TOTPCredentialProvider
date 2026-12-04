/* TOTP Credential Provider
 * SecretStore.cpp — DPAPI-encrypted per-user secret storage implementation
 *
 * Registry structure:
 *   HKLM\SOFTWARE\TOTPCredentialProvider\Users\{SID}\
 *     Secret    (REG_BINARY) — DPAPI-encrypted TOTP secret
 *     Enrolled  (REG_DWORD)  — 1 if enrollment completed
 *
 * Copyright 2026 — Apache License, Version 2.0
 */

#include "SecretStore.h"
#include "Logger.h"

#include <wincrypt.h>
#include <bcrypt.h>
#include <sddl.h>
#include <lmcons.h>
#include <security.h>
#include <cstring>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

const std::wstring SecretStore::registryBasePath =
    L"SOFTWARE\\TOTPCredentialProvider\\Users\\";

// ---------------------------------------------------------------------------
// GetUserKeyPath — Full registry path for a user SID
// ---------------------------------------------------------------------------
std::wstring SecretStore::GetUserKeyPath(const std::wstring& userSID)
{
    return registryBasePath + userSID;
}

// ---------------------------------------------------------------------------
// HasSecret — Check if a TOTP secret exists for the user
// ---------------------------------------------------------------------------
bool SecretStore::HasSecret(const std::wstring& userSID)
{
    if (userSID.empty()) return false;

    HKEY hKey;
    std::wstring path = GetUserKeyPath(userSID);

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS)
        return false;

    DWORD type = 0;
    DWORD size = 0;
    LONG result = RegQueryValueExW(hKey, L"Secret", nullptr, &type, nullptr, &size);
    RegCloseKey(hKey);

    return (result == ERROR_SUCCESS && type == REG_BINARY && size > 0);
}

// ---------------------------------------------------------------------------
// IsEnrolled — Check if the user has completed enrollment
// ---------------------------------------------------------------------------
bool SecretStore::IsEnrolled(const std::wstring& userSID)
{
    if (userSID.empty()) return false;

    HKEY hKey;
    std::wstring path = GetUserKeyPath(userSID);

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS)
        return false;

    DWORD value = 0;
    DWORD size = sizeof(DWORD);
    DWORD type = 0;

    LONG result = RegQueryValueExW(hKey, L"Enrolled", nullptr, &type,
        reinterpret_cast<LPBYTE>(&value), &size);
    RegCloseKey(hKey);

    return (result == ERROR_SUCCESS && type == REG_DWORD && value == 1);
}

// ---------------------------------------------------------------------------
// GetSecret — Retrieve and decrypt the TOTP secret
// ---------------------------------------------------------------------------
std::vector<uint8_t> SecretStore::GetSecret(const std::wstring& userSID)
{
    if (userSID.empty()) return {};

    HKEY hKey;
    std::wstring path = GetUserKeyPath(userSID);

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS)
    {
        DebugPrint("SecretStore::GetSecret — Failed to open registry key");
        return {};
    }

    // First query to get the size
    DWORD type = 0;
    DWORD size = 0;
    if (RegQueryValueExW(hKey, L"Secret", nullptr, &type, nullptr, &size) != ERROR_SUCCESS ||
        type != REG_BINARY || size == 0)
    {
        RegCloseKey(hKey);
        DebugPrint("SecretStore::GetSecret — No secret found");
        return {};
    }

    // Read the encrypted data
    std::vector<uint8_t> encrypted(size);
    if (RegQueryValueExW(hKey, L"Secret", nullptr, nullptr,
        encrypted.data(), &size) != ERROR_SUCCESS)
    {
        RegCloseKey(hKey);
        DebugPrint("SecretStore::GetSecret — Failed to read secret");
        return {};
    }
    RegCloseKey(hKey);

    // Decrypt with DPAPI
    return DecryptData(encrypted);
}

// ---------------------------------------------------------------------------
// Registry DACL Hardening (SYSTEM + Administrators only, inheritance disabled)
// ---------------------------------------------------------------------------
namespace
{
    HRESULT ApplyRestrictedDaclToKey(const std::wstring& subKeyPath)
    {
        PSECURITY_DESCRIPTOR pSD = nullptr;
        // D:P = Protected DACL (no inherited read access from HKLM\SOFTWARE)
        // SY = Local SYSTEM (Full Control), BA = Builtin Administrators (Full Control)
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)",
            SDDL_REVISION_1, &pSD, nullptr))
        {
            return HRESULT_FROM_WIN32(GetLastError());
        }

        HKEY hKey = nullptr;
        DWORD disp = 0;
        SECURITY_ATTRIBUTES sa = { sizeof(sa), pSD, FALSE };
        LONG res = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subKeyPath.c_str(),
            0, nullptr,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE | WRITE_DAC,
            &sa,
            &hKey,
            &disp);

        if (res == ERROR_SUCCESS)
        {
            // Enforce DACL even if key already existed with permissive ACLs
            RegSetKeySecurity(hKey, DACL_SECURITY_INFORMATION, pSD);
            RegCloseKey(hKey);
        }

        LocalFree(pSD);
        return HRESULT_FROM_WIN32(res);
    }
}

HRESULT SecretStore::HardenRegistrySecurity()
{
    HRESULT hr1 = ApplyRestrictedDaclToKey(L"SOFTWARE\\TOTPCredentialProvider");
    HRESULT hr2 = ApplyRestrictedDaclToKey(L"SOFTWARE\\TOTPCredentialProvider\\Users");
    return SUCCEEDED(hr1) ? hr2 : hr1;
}

bool SecretStore::IsRegistryHardened()
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\TOTPCredentialProvider",
        0, READ_CONTROL, &hKey) != ERROR_SUCCESS)
        return false;

    DWORD cb = 0;
    RegGetKeySecurity(hKey, DACL_SECURITY_INFORMATION, nullptr, &cb);
    if (cb == 0) { RegCloseKey(hKey); return false; }

    std::vector<BYTE> buf(cb);
    bool hardened = false;
    if (RegGetKeySecurity(hKey, DACL_SECURITY_INFORMATION,
        reinterpret_cast<PSECURITY_DESCRIPTOR>(buf.data()), &cb) == ERROR_SUCCESS)
    {
        SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
        DWORD rev = 0;
        if (GetSecurityDescriptorControl(reinterpret_cast<PSECURITY_DESCRIPTOR>(buf.data()), &ctrl, &rev))
        {
            hardened = (ctrl & SE_DACL_PROTECTED) != 0;
        }
    }
    RegCloseKey(hKey);
    return hardened;
}

// ---------------------------------------------------------------------------
// StoreSecret — Encrypt and store a TOTP secret
// ---------------------------------------------------------------------------
HRESULT SecretStore::StoreSecret(const std::wstring& userSID,
    const std::vector<uint8_t>& secret)
{
    if (userSID.empty() || secret.empty()) return E_INVALIDARG;

    // Encrypt with DPAPI
    std::vector<uint8_t> encrypted = EncryptData(secret);
    if (encrypted.empty())
    {
        DebugPrint("SecretStore::StoreSecret — DPAPI encryption failed");
        return E_FAIL;
    }

    // Ensure parent keys and user key are restricted to SYSTEM + Administrators
    HardenRegistrySecurity();
    std::wstring path = GetUserKeyPath(userSID);
    ApplyRestrictedDaclToKey(path);

    // Open registry key
    HKEY hKey;
    DWORD disposition;

    LONG result = RegCreateKeyExW(
        HKEY_LOCAL_MACHINE,
        path.c_str(),
        0, nullptr,
        REG_OPTION_NON_VOLATILE,
        KEY_WRITE,
        nullptr,
        &hKey,
        &disposition);

    if (result != ERROR_SUCCESS)
    {
        DebugPrint("SecretStore::StoreSecret — Failed to create registry key");
        return HRESULT_FROM_WIN32(result);
    }

    // Write encrypted secret
    result = RegSetValueExW(hKey, L"Secret", 0, REG_BINARY,
        encrypted.data(), static_cast<DWORD>(encrypted.size()));

    if (result != ERROR_SUCCESS)
    {
        RegCloseKey(hKey);
        DebugPrint("SecretStore::StoreSecret — Failed to write secret");
        return HRESULT_FROM_WIN32(result);
    }

    // Write enrollment time
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    DWORD64 enrollTime = uli.QuadPart;
    RegSetValueExW(hKey, L"EnrollmentTime", 0, REG_QWORD,
        reinterpret_cast<const BYTE*>(&enrollTime), sizeof(DWORD64));

    RegCloseKey(hKey);

    DebugPrint("SecretStore::StoreSecret — Secret stored successfully");
    return S_OK;
}

// ---------------------------------------------------------------------------
// MarkEnrolled — Set the enrolled flag
// ---------------------------------------------------------------------------
HRESULT SecretStore::MarkEnrolled(const std::wstring& userSID)
{
    if (userSID.empty()) return E_INVALIDARG;

    HKEY hKey;
    std::wstring path = GetUserKeyPath(userSID);

    LONG result = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_WRITE, &hKey);
    if (result != ERROR_SUCCESS)
        return HRESULT_FROM_WIN32(result);

    DWORD enrolled = 1;
    result = RegSetValueExW(hKey, L"Enrolled", 0, REG_DWORD,
        reinterpret_cast<const BYTE*>(&enrolled), sizeof(DWORD));
    RegCloseKey(hKey);

    if (result == ERROR_SUCCESS)
        DebugPrint("SecretStore::MarkEnrolled — User marked as enrolled");

    return HRESULT_FROM_WIN32(result);
}

// ---------------------------------------------------------------------------
// DeleteSecret — Remove a user's TOTP data (admin reset)
// ---------------------------------------------------------------------------
HRESULT SecretStore::DeleteSecret(const std::wstring& userSID)
{
    if (userSID.empty()) return E_INVALIDARG;

    std::wstring path = GetUserKeyPath(userSID);
    LONG result = RegDeleteTreeW(HKEY_LOCAL_MACHINE, path.c_str());

    if (result == ERROR_SUCCESS || result == ERROR_FILE_NOT_FOUND)
    {
        DebugPrint("SecretStore::DeleteSecret — User secret deleted");
        return S_OK;
    }

    return HRESULT_FROM_WIN32(result);
}

// ---------------------------------------------------------------------------
// GetUserSID — Resolve username to SID string
// ---------------------------------------------------------------------------
std::wstring SecretStore::GetUserSID(const std::wstring& username)
{
    if (username.empty()) return L"";

    DWORD sidSize = 0;
    DWORD domainSize = 0;
    SID_NAME_USE sidType;

    // First call to get sizes
    LookupAccountNameW(nullptr, username.c_str(), nullptr, &sidSize,
        nullptr, &domainSize, &sidType);

    if (sidSize == 0) return L"";

    std::vector<BYTE> sidBuffer(sidSize);
    std::vector<wchar_t> domainBuffer(domainSize);

    if (!LookupAccountNameW(nullptr, username.c_str(),
        sidBuffer.data(), &sidSize,
        domainBuffer.data(), &domainSize, &sidType))
    {
        DebugPrint("SecretStore::GetUserSID — LookupAccountName failed");
        return L"";
    }

    LPWSTR sidString = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<PSID>(sidBuffer.data()), &sidString))
    {
        DebugPrint("SecretStore::GetUserSID — ConvertSidToStringSid failed");
        return L"";
    }

    std::wstring result(sidString);
    LocalFree(sidString);
    return result;
}

// ---------------------------------------------------------------------------
// DPAPI Encryption
// ---------------------------------------------------------------------------
std::vector<uint8_t> SecretStore::EncryptData(const std::vector<uint8_t>& plaintext)
{
    DATA_BLOB input;
    input.pbData = const_cast<BYTE*>(plaintext.data());
    input.cbData = static_cast<DWORD>(plaintext.size());

    DATA_BLOB output = { 0 };

    // Encrypt with DPAPI — CRYPTPROTECT_LOCAL_MACHINE makes it machine-scope
    // (decryptable by any user/process on this machine running as SYSTEM)
    if (!CryptProtectData(
        &input,
        L"TOTP Secret",     // Description
        nullptr,            // Optional entropy
        nullptr,            // Reserved
        nullptr,            // Prompt struct
        CRYPTPROTECT_LOCAL_MACHINE, // Machine scope
        &output))
    {
        DebugPrint("SecretStore::EncryptData — CryptProtectData failed");
        return {};
    }

    std::vector<uint8_t> result(output.pbData, output.pbData + output.cbData);
    LocalFree(output.pbData);
    return result;
}

// ---------------------------------------------------------------------------
// DPAPI Decryption
// ---------------------------------------------------------------------------
std::vector<uint8_t> SecretStore::DecryptData(const std::vector<uint8_t>& ciphertext)
{
    DATA_BLOB input;
    input.pbData = const_cast<BYTE*>(ciphertext.data());
    input.cbData = static_cast<DWORD>(ciphertext.size());

    DATA_BLOB output = { 0 };

    if (!CryptUnprotectData(
        &input,
        nullptr,            // Description out
        nullptr,            // Optional entropy
        nullptr,            // Reserved
        nullptr,            // Prompt struct
        CRYPTPROTECT_LOCAL_MACHINE,
        &output))
    {
        DebugPrint("SecretStore::DecryptData — CryptUnprotectData failed");
        return {};
    }

    std::vector<uint8_t> result(output.pbData, output.pbData + output.cbData);
    // Secure zero the DPAPI output before freeing
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return result;
}

// ---------------------------------------------------------------------------
// Backup Codes Helpers (Salted SHA-256 + DPAPI)
// ---------------------------------------------------------------------------
namespace
{
    constexpr uint32_t BACKUP_BLOB_MAGIC = 0x314B4254; // 'TBK1'
    constexpr size_t   BACKUP_SALT_LEN   = 16;
    constexpr size_t   BACKUP_HASH_LEN   = 32;
    constexpr size_t   BACKUP_ENTRY_LEN  = BACKUP_SALT_LEN + BACKUP_HASH_LEN;

    std::string NormalizeBackupCode(const std::string& input)
    {
        std::string out;
        out.reserve(input.size());
        for (unsigned char c : input)
        {
            if (c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n')
                continue;
            if (c >= 'a' && c <= 'z')
                out.push_back(static_cast<char>(c - 'a' + 'A'));
            else
                out.push_back(static_cast<char>(c));
        }
        return out;
    }

    bool ComputeSaltedSHA256(const uint8_t* salt, size_t saltLen,
        const std::string& normalizedCode, uint8_t outHash[BACKUP_HASH_LEN])
    {
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        BCRYPT_HASH_HANDLE hHash = nullptr;
        bool ok = false;

        if (NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)))
        {
            if (NT_SUCCESS(BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0)))
            {
                if (NT_SUCCESS(BCryptHashData(hHash, const_cast<PUCHAR>(salt), static_cast<ULONG>(saltLen), 0)) &&
                    NT_SUCCESS(BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(normalizedCode.data())),
                        static_cast<ULONG>(normalizedCode.size()), 0)) &&
                    NT_SUCCESS(BCryptFinishHash(hHash, outHash, BACKUP_HASH_LEN, 0)))
                {
                    ok = true;
                }
                BCryptDestroyHash(hHash);
            }
            BCryptCloseAlgorithmProvider(hAlg, 0);
        }
        return ok;
    }

    bool ConstantTimeEqual(const uint8_t* a, const uint8_t* b, size_t len)
    {
        volatile uint8_t diff = 0;
        for (size_t i = 0; i < len; ++i)
            diff |= static_cast<uint8_t>(a[i] ^ b[i]);
        return diff == 0;
    }

    struct BackupEntry
    {
        uint8_t salt[BACKUP_SALT_LEN];
        uint8_t hash[BACKUP_HASH_LEN];
    };

    bool DeserializeBackupBlob(const std::vector<uint8_t>& plain, std::vector<BackupEntry>& outEntries)
    {
        outEntries.clear();
        if (plain.size() < 8) return false;

        uint32_t magic = 0, count = 0;
        std::memcpy(&magic, plain.data(), 4);
        std::memcpy(&count, plain.data() + 4, 4);

        if (magic != BACKUP_BLOB_MAGIC || count > 100) return false;
        if (plain.size() != 8 + static_cast<size_t>(count) * BACKUP_ENTRY_LEN) return false;

        outEntries.resize(count);
        for (uint32_t i = 0; i < count; ++i)
        {
            const uint8_t* p = plain.data() + 8 + static_cast<size_t>(i) * BACKUP_ENTRY_LEN;
            std::memcpy(outEntries[i].salt, p, BACKUP_SALT_LEN);
            std::memcpy(outEntries[i].hash, p + BACKUP_SALT_LEN, BACKUP_HASH_LEN);
        }
        return true;
    }

    std::vector<uint8_t> SerializeBackupBlob(const std::vector<BackupEntry>& entries)
    {
        uint32_t magic = BACKUP_BLOB_MAGIC;
        uint32_t count = static_cast<uint32_t>(entries.size());
        std::vector<uint8_t> buf(8 + entries.size() * BACKUP_ENTRY_LEN);
        std::memcpy(buf.data(), &magic, 4);
        std::memcpy(buf.data() + 4, &count, 4);
        for (size_t i = 0; i < entries.size(); ++i)
        {
            uint8_t* p = buf.data() + 8 + i * BACKUP_ENTRY_LEN;
            std::memcpy(p, entries[i].salt, BACKUP_SALT_LEN);
            std::memcpy(p + BACKUP_SALT_LEN, entries[i].hash, BACKUP_HASH_LEN);
        }
        return buf;
    }
}

// ---------------------------------------------------------------------------
// GenerateBackupCodes — Produce N cryptographically random XXXX-XXXX codes
// ---------------------------------------------------------------------------
std::vector<std::string> SecretStore::GenerateBackupCodes(int count)
{
    static const char kAlphabet[] = "ABCDEFGHJKMNPQRSTVWXYZ23456789"; // 30 unambiguous chars
    constexpr size_t kAlphaLen = sizeof(kAlphabet) - 1;               // 30
    constexpr uint8_t kMaxUnbiased = static_cast<uint8_t>(256 - (256 % kAlphaLen)); // 240

    if (count < 1) count = 1;
    if (count > 20) count = 20;

    std::vector<std::string> codes;
    codes.reserve(count);

    for (int i = 0; i < count; ++i)
    {
        std::string code;
        code.reserve(9);
        int generated = 0;
        while (generated < 8)
        {
            uint8_t rnd[16];
            if (!NT_SUCCESS(BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
                return {};

            for (uint8_t b : rnd)
            {
                if (b >= kMaxUnbiased) continue; // Rejection sampling for uniform distribution
                if (generated == 4) code.push_back('-');
                code.push_back(kAlphabet[b % kAlphaLen]);
                generated++;
                if (generated == 8) break;
            }
        }
        codes.push_back(code);
    }

    return codes;
}

// ---------------------------------------------------------------------------
// StoreBackupCodes — Hash & DPAPI-encrypt backup codes into HKLM
// ---------------------------------------------------------------------------
HRESULT SecretStore::StoreBackupCodes(const std::wstring& userSID,
    const std::vector<std::string>& codes)
{
    if (userSID.empty()) return E_INVALIDARG;
    if (codes.empty()) return ClearBackupCodes(userSID);

    std::vector<BackupEntry> entries;
    entries.reserve(codes.size());

    for (const auto& raw : codes)
    {
        std::string norm = NormalizeBackupCode(raw);
        if (norm.empty()) continue;

        BackupEntry entry = {};
        if (!NT_SUCCESS(BCryptGenRandom(nullptr, entry.salt, BACKUP_SALT_LEN, BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
            return E_FAIL;

        if (!ComputeSaltedSHA256(entry.salt, BACKUP_SALT_LEN, norm, entry.hash))
            return E_FAIL;

        entries.push_back(entry);
    }

    if (entries.empty()) return E_INVALIDARG;

    std::vector<uint8_t> plain = SerializeBackupBlob(entries);
    std::vector<uint8_t> encrypted = EncryptData(plain);
    SecureZeroMemory(plain.data(), plain.size());

    if (encrypted.empty()) return E_FAIL;

    HardenRegistrySecurity();
    std::wstring path = GetUserKeyPath(userSID);
    ApplyRestrictedDaclToKey(path);

    HKEY hKey = nullptr;
    DWORD disposition = 0;
    LONG result = RegCreateKeyExW(
        HKEY_LOCAL_MACHINE,
        path.c_str(),
        0, nullptr,
        REG_OPTION_NON_VOLATILE,
        KEY_WRITE,
        nullptr,
        &hKey,
        &disposition);

    if (result != ERROR_SUCCESS)
        return HRESULT_FROM_WIN32(result);

    result = RegSetValueExW(hKey, L"BackupCodes", 0, REG_BINARY,
        encrypted.data(), static_cast<DWORD>(encrypted.size()));

    if (result == ERROR_SUCCESS)
    {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        ULARGE_INTEGER uli;
        uli.LowPart = ft.dwLowDateTime;
        uli.HighPart = ft.dwHighDateTime;
        DWORD64 createdTime = uli.QuadPart;
        RegSetValueExW(hKey, L"BackupCodesCreated", 0, REG_QWORD,
            reinterpret_cast<const BYTE*>(&createdTime), sizeof(DWORD64));
    }

    RegCloseKey(hKey);
    return HRESULT_FROM_WIN32(result);
}

// ---------------------------------------------------------------------------
// GetBackupCodeCount — Return remaining unused backup codes
// ---------------------------------------------------------------------------
int SecretStore::GetBackupCodeCount(const std::wstring& userSID)
{
    if (userSID.empty()) return 0;

    HKEY hKey = nullptr;
    std::wstring path = GetUserKeyPath(userSID);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS)
        return 0;

    DWORD type = 0, size = 0;
    if (RegQueryValueExW(hKey, L"BackupCodes", nullptr, &type, nullptr, &size) != ERROR_SUCCESS ||
        type != REG_BINARY || size == 0)
    {
        RegCloseKey(hKey);
        return 0;
    }

    std::vector<uint8_t> encrypted(size);
    LONG res = RegQueryValueExW(hKey, L"BackupCodes", nullptr, nullptr, encrypted.data(), &size);
    RegCloseKey(hKey);
    if (res != ERROR_SUCCESS) return 0;

    std::vector<uint8_t> plain = DecryptData(encrypted);
    if (plain.empty()) return 0;

    std::vector<BackupEntry> entries;
    bool ok = DeserializeBackupBlob(plain, entries);
    SecureZeroMemory(plain.data(), plain.size());

    return ok ? static_cast<int>(entries.size()) : 0;
}

// ---------------------------------------------------------------------------
// ValidateAndConsumeBackupCode — Verify a backup code and remove it on match
// ---------------------------------------------------------------------------
bool SecretStore::ValidateAndConsumeBackupCode(const std::wstring& userSID,
    const std::string& inputCode)
{
    if (userSID.empty() || inputCode.empty()) return false;

    std::string norm = NormalizeBackupCode(inputCode);
    if (norm.size() < 6) return false;

    HKEY hKey = nullptr;
    std::wstring path = GetUserKeyPath(userSID);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_READ | KEY_WRITE, &hKey) != ERROR_SUCCESS)
        return false;

    DWORD type = 0, size = 0;
    if (RegQueryValueExW(hKey, L"BackupCodes", nullptr, &type, nullptr, &size) != ERROR_SUCCESS ||
        type != REG_BINARY || size == 0)
    {
        RegCloseKey(hKey);
        return false;
    }

    std::vector<uint8_t> encrypted(size);
    if (RegQueryValueExW(hKey, L"BackupCodes", nullptr, nullptr, encrypted.data(), &size) != ERROR_SUCCESS)
    {
        RegCloseKey(hKey);
        return false;
    }

    std::vector<uint8_t> plain = DecryptData(encrypted);
    std::vector<BackupEntry> entries;
    bool parsed = DeserializeBackupBlob(plain, entries);
    if (!plain.empty()) SecureZeroMemory(plain.data(), plain.size());

    if (!parsed || entries.empty())
    {
        RegCloseKey(hKey);
        return false;
    }

    int matchedIdx = -1;
    for (size_t i = 0; i < entries.size(); ++i)
    {
        uint8_t candidateHash[BACKUP_HASH_LEN] = {};
        if (ComputeSaltedSHA256(entries[i].salt, BACKUP_SALT_LEN, norm, candidateHash))
        {
            if (ConstantTimeEqual(candidateHash, entries[i].hash, BACKUP_HASH_LEN) && matchedIdx < 0)
            {
                matchedIdx = static_cast<int>(i);
            }
        }
        SecureZeroMemory(candidateHash, sizeof(candidateHash));
    }

    if (matchedIdx < 0)
    {
        RegCloseKey(hKey);
        return false;
    }

    // Consume the matched single-use backup code
    entries.erase(entries.begin() + matchedIdx);

    if (entries.empty())
    {
        RegDeleteValueW(hKey, L"BackupCodes");
        DebugPrint("SecretStore::ValidateAndConsumeBackupCode — Backup code validated and consumed (0 remaining)");
    }
    else
    {
        std::vector<uint8_t> updatedPlain = SerializeBackupBlob(entries);
        std::vector<uint8_t> updatedEnc = EncryptData(updatedPlain);
        SecureZeroMemory(updatedPlain.data(), updatedPlain.size());
        if (!updatedEnc.empty())
        {
            RegSetValueExW(hKey, L"BackupCodes", 0, REG_BINARY,
                updatedEnc.data(), static_cast<DWORD>(updatedEnc.size()));
        }
        DebugPrint("SecretStore::ValidateAndConsumeBackupCode — Backup code validated and consumed (" +
            std::to_string(entries.size()) + " remaining)");
    }

    RegCloseKey(hKey);
    return true;
}

// ---------------------------------------------------------------------------
// ClearBackupCodes — Delete stored backup codes for a user
// ---------------------------------------------------------------------------
HRESULT SecretStore::ClearBackupCodes(const std::wstring& userSID)
{
    if (userSID.empty()) return E_INVALIDARG;

    HKEY hKey = nullptr;
    std::wstring path = GetUserKeyPath(userSID);
    LONG result = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_WRITE, &hKey);
    if (result == ERROR_FILE_NOT_FOUND)
        return S_OK;
    if (result != ERROR_SUCCESS)
        return HRESULT_FROM_WIN32(result);

    LONG r1 = RegDeleteValueW(hKey, L"BackupCodes");
    RegDeleteValueW(hKey, L"BackupCodesCreated");
    RegCloseKey(hKey);

    if (r1 == ERROR_SUCCESS || r1 == ERROR_FILE_NOT_FOUND)
    {
        DebugPrint("SecretStore::ClearBackupCodes — Backup codes cleared");
        return S_OK;
    }
    return HRESULT_FROM_WIN32(r1);
}
