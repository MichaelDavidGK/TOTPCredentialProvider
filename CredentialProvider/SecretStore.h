/* TOTP Credential Provider
 * SecretStore.h — DPAPI-encrypted per-user TOTP secret storage
 *
 * Stores TOTP secrets in a protected HKLM registry key.
 * Each user gets their own subkey identified by SID.
 * Secrets are encrypted using DPAPI (machine scope).
 *
 * Copyright 2026 — Apache License, Version 2.0
 */

#pragma once

#include <string>
#include <vector>
#include <cstdint>
#include <windows.h>

class SecretStore
{
public:
    // Registry base path for secret storage
    static const std::wstring registryBasePath;

    // Check if a TOTP secret exists for the given user SID
    static bool HasSecret(const std::wstring& userSID);

    // Check if the user has completed enrollment
    static bool IsEnrolled(const std::wstring& userSID);

    // Get the decrypted TOTP secret for the given user SID
    // Returns empty vector if not found or decryption fails
    static std::vector<uint8_t> GetSecret(const std::wstring& userSID);

    // Store an encrypted TOTP secret for the given user SID
    static HRESULT StoreSecret(const std::wstring& userSID,
        const std::vector<uint8_t>& secret);

    // Mark the user as enrolled (TOTP setup completed)
    static HRESULT MarkEnrolled(const std::wstring& userSID);

    // Delete a user's TOTP secret (for admin reset)
    static HRESULT DeleteSecret(const std::wstring& userSID);

    // Get the SID string for a given username
    static std::wstring GetUserSID(const std::wstring& username);

    // --- Optional One-Time Backup Codes ---
    // Generate N cryptographically random single-use backup codes (XXXX-XXXX format)
    static std::vector<std::string> GenerateBackupCodes(int count = 10);

    // Hash (salted SHA-256) and DPAPI-encrypt backup codes for a user SID (replaces existing)
    static HRESULT StoreBackupCodes(const std::wstring& userSID,
        const std::vector<std::string>& codes);

    // Return how many unused backup codes remain for the user SID (0 if none)
    static int GetBackupCodeCount(const std::wstring& userSID);

    // Validate a user-entered backup code; if valid, permanently consume it and return true
    static bool ValidateAndConsumeBackupCode(const std::wstring& userSID,
        const std::string& inputCode);

    // Remove all stored backup codes for the user SID
    static HRESULT ClearBackupCodes(const std::wstring& userSID);

    // Restrict HKLM\SOFTWARE\TOTPCredentialProvider ACLs to SYSTEM + Administrators only
    static HRESULT HardenRegistrySecurity();

    // Check whether HKLM\SOFTWARE\TOTPCredentialProvider has a protected (hardened) DACL
    static bool IsRegistryHardened();

private:
    // DPAPI encryption/decryption
    static std::vector<uint8_t> EncryptData(const std::vector<uint8_t>& plaintext);
    static std::vector<uint8_t> DecryptData(const std::vector<uint8_t>& ciphertext);

    // Get the full registry path for a user SID
    static std::wstring GetUserKeyPath(const std::wstring& userSID);
};
