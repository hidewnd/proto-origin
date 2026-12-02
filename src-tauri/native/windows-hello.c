#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ncrypt.h>
#include <bcrypt.h>
#include <sddl.h>
#include <strsafe.h>
#include <stdbool.h>
#include <string.h>

// Passport KSP 按用户 SID 和应用命名持久密钥。同一台设备上的库共用此容器，
// 每个库各有一份独立的随机凭据；创建新库绝不能覆盖已有容器。
static SECURITY_STATUS hello_key_name(WCHAR *name, size_t capacity) {
    union { TOKEN_USER user; BYTE bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]; } info;
    HANDLE token;
    DWORD used;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return HRESULT_FROM_WIN32(GetLastError());
    BOOL read = GetTokenInformation(token, TokenUser, &info, sizeof(info), &used);
    DWORD error = read ? ERROR_SUCCESS : GetLastError();
    CloseHandle(token);
    if (error) return HRESULT_FROM_WIN32(error);
    LPWSTR sid = NULL;
    if (!ConvertSidToStringSidW(info.user.User.Sid, &sid)) return HRESULT_FROM_WIN32(GetLastError());
    HRESULT status = StringCchPrintfW(name, capacity, L"%ls//ProtoOrigin//LocalVault", sid);
    LocalFree(sid);
    return status;
}

static SECURITY_STATUS cache_policy(NCRYPT_KEY_HANDLE key, bool write, DWORD *value) {
    // 两代 Passport KSP 的强制验证策略属性名不同。只接受可以写入并读回的策略。
    const WCHAR *names[] = {L"NgcCacheType", L"NgcCacheTypeProperty"};
    SECURITY_STATUS status = NTE_NOT_SUPPORTED;
    for (size_t i = 0; i < ARRAYSIZE(names); ++i) {
        DWORD used = 0;
        status = write
            ? NCryptSetProperty(key, names[i], (PBYTE)value, sizeof(*value), 0)
            : NCryptGetProperty(key, names[i], (PBYTE)value, sizeof(*value), &used, 0);
        if (!status) return (write || used == sizeof(*value)) ? ERROR_SUCCESS : NTE_BAD_DATA;
        if (status != NTE_NOT_SUPPORTED && status != NTE_NOT_FOUND && status != NTE_INVALID_PARAMETER)
            break;
    }
    return status;
}

SECURITY_STATUS po_hello_credential(HWND hwnd, bool enroll, BYTE secret[32], BYTE wrapped[256]) {
    WCHAR name[256];
    NCRYPT_PROV_HANDLE provider = 0;
    NCRYPT_KEY_HANDLE key = 0;
    BYTE decrypted[256] = {0};
    DWORD size = 0, bits = 2048, usage = NCRYPT_ALLOW_DECRYPT_FLAG | NCRYPT_ALLOW_SIGNING_FLAG;
    DWORD mandatory = 1, gesture = NCRYPT_PIN_CACHE_REQUIRE_GESTURE_FLAG;
    SECURITY_STATUS status = hello_key_name(name, ARRAYSIZE(name));
    if (status) goto done;
    status = NCryptOpenStorageProvider(&provider, MS_NGC_KEY_STORAGE_PROVIDER, 0);
    if (status) goto done;
    status = NCryptOpenKey(provider, &key, name, 0, 0);
    if (enroll && (status == NTE_NO_KEY || status == NTE_BAD_KEYSET || status == NTE_NOT_FOUND)) {
        status = NCryptCreatePersistedKey(provider, &key, BCRYPT_RSA_ALGORITHM, name, 0, 0);
        if (status) goto done;
        status = NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (PBYTE)&bits, sizeof(bits), 0);
        if (status) goto done;
        status = NCryptSetProperty(key, NCRYPT_KEY_USAGE_PROPERTY, (PBYTE)&usage, sizeof(usage), 0);
        if (status) goto done;
        status = cache_policy(key, true, &mandatory);
        if (status) goto done;
        status = NCryptSetProperty(key, NCRYPT_WINDOW_HANDLE_PROPERTY, (PBYTE)&hwnd, sizeof(hwnd), 0);
        if (status && status != NTE_BAD_DATA) goto done;
        status = NCryptFinalizeKey(key, 0);
    }
    if (status) goto done;
    status = cache_policy(key, false, &mandatory);
    if (status) goto done;
    status = NCryptGetProperty(key, NCRYPT_KEY_USAGE_PROPERTY, (PBYTE)&usage, sizeof(usage), &size, 0);
    if (status) goto done;
    if (mandatory != 1 || size != sizeof(usage) || (usage & NCRYPT_ALLOW_KEY_IMPORT_FLAG)) {
        status = NTE_PERM;
        goto done;
    }
    if (enroll) {
        status = NCryptEncrypt(key, secret, 32, NULL, wrapped, 256, &size, NCRYPT_PAD_PKCS1_FLAG);
        if (status) goto done;
        if (size != 256) { status = NTE_BAD_DATA; goto done; }
    }
    status = NCryptSetProperty(key, NCRYPT_WINDOW_HANDLE_PROPERTY, (PBYTE)&hwnd, sizeof(hwnd), 0);
    if (status && status != NTE_BAD_DATA) goto done;
    const WCHAR prompt[] = L"ProtoOrigin - 验证本机密钥库 / Verify this local vault";
    status = NCryptSetProperty(key, NCRYPT_USE_CONTEXT_PROPERTY, (PBYTE)prompt, sizeof(prompt), 0);
    if (status) goto done;
    status = NCryptSetProperty(key, NCRYPT_PIN_CACHE_IS_GESTURE_REQUIRED_PROPERTY,
                               (PBYTE)&gesture, sizeof(gesture), 0);
    if (status) goto done;
    // 建库和恢复也实际解封一次；用户取消、设备不支持时，不发布无法解锁的本地库。
    status = NCryptDecrypt(key, wrapped, 256, NULL, decrypted, sizeof(decrypted), &size, NCRYPT_PAD_PKCS1_FLAG);
    if (!status) {
        if (size != 32 || (enroll && memcmp(secret, decrypted, 32) != 0))
            status = NTE_BAD_DATA;
        else
            memcpy(secret, decrypted, 32);
    }
done:
    SecureZeroMemory(decrypted, sizeof(decrypted));
    if (key) NCryptFreeObject(key);
    if (provider) NCryptFreeObject(provider);
    return status;
}
