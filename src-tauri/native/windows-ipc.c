#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <stdbool.h>

// 使用进程令牌的用户 SID。提升权限时令牌的默认所有者可能是管理员组。
static DWORD current_user(void *buffer, DWORD capacity) {
    HANDLE token;
    DWORD size;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return GetLastError();
    DWORD error = GetTokenInformation(token, TokenUser, buffer, capacity, &size) ? 0 : GetLastError();
    CloseHandle(token);
    return error;
}

DWORD po_create_pipes(const WCHAR *path, HANDLE *pipes, DWORD count) {
    union { TOKEN_USER user; BYTE bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]; } token;
    DWORD error = current_user(&token, sizeof(token));
    if (error) return error;
    EXPLICIT_ACCESSW access = {0};
    access.grfAccessPermissions = GENERIC_ALL;
    access.grfAccessMode = SET_ACCESS;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.TrusteeType = TRUSTEE_IS_USER;
    access.Trustee.ptstrName = (LPWSTR)token.user.User.Sid;
    PACL acl = NULL;
    error = SetEntriesInAclW(1, &access, NULL, &acl);
    if (error) return error;
    SECURITY_DESCRIPTOR descriptor;
    SECURITY_ATTRIBUTES attributes = {sizeof(attributes), &descriptor, FALSE};
    if (InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) &&
        SetSecurityDescriptorOwner(&descriptor, token.user.User.Sid, FALSE) &&
        SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE)) {
        // 只有首个实例抢占端点，后续连接使用相同的当前用户 ACL 和实例上限。
        for (DWORD i = 0; i < count; ++i) {
            DWORD flags = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
            if (i == 0) flags |= FILE_FLAG_FIRST_PIPE_INSTANCE;
            pipes[i] = CreateNamedPipeW(path, flags,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                count, 65536, 65536, 0, &attributes);
            if (pipes[i] == INVALID_HANDLE_VALUE) {
                error = GetLastError();
                while (i > 0) CloseHandle(pipes[--i]);
                break;
            }
        }
    } else {
        error = GetLastError();
    }
    LocalFree(acl);
    return error;
}

DWORD po_check_pipe_owner(HANDLE pipe) {
    union { TOKEN_USER user; BYTE bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]; } token;
    DWORD error = current_user(&token, sizeof(token));
    if (error) return error;
    PSID owner = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    error = GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner,
                            NULL, NULL, NULL, &descriptor);
    if (!error && (!owner || !EqualSid(token.user.User.Sid, owner))) error = ERROR_ACCESS_DENIED;
    if (descriptor) LocalFree(descriptor);
    return error;
}

#include <tlhelp32.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>

// Windows 可指定进程的逻辑父进程。只有标准流和父进程均指向同一宿主才允许共享。
DWORD po_stdio_owner(void) {
    DWORD input = 0, output = 0;
    if (!GetNamedPipeServerProcessId(GetStdHandle(STD_INPUT_HANDLE), &input) ||
        !GetNamedPipeServerProcessId(GetStdHandle(STD_OUTPUT_HANDLE), &output) ||
        !input || input != output || input == GetCurrentProcessId()) return 0;
    return input;
}

static bool parent_image(DWORD peer, DWORD stdio_owner, const WCHAR *bridge, WCHAR *path) {
    if (!peer || !stdio_owner) return 0;
    DWORD size = 32768, parent = 0;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, peer);
    if (!process) return 0;
    BOOL ok = QueryFullProcessImageNameW(process, 0, path, &size);
    CloseHandle(process);
    if (!ok || _wcsicmp(path, bridge)) return 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W entry = {sizeof(entry)};
    for (BOOL more = Process32FirstW(snap, &entry); more; more = Process32NextW(snap, &entry)) {
        if (entry.th32ProcessID == peer) { parent = entry.th32ParentProcessID; break; }
    }
    CloseHandle(snap);
    if (!parent || parent != stdio_owner) return 0;
    process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, parent);
    if (!process) return 0;
    size = 32768;
    ok = QueryFullProcessImageNameW(process, 0, path, &size);
    CloseHandle(process);
    return ok;
}

bool po_askpass_child(DWORD peer, DWORD ssh, const WCHAR *bridge) {
    WCHAR parent[32768];
    return parent_image(peer, ssh, bridge, parent);
}

// 内置规则沿用已验证的发布者。自定义规则还固定签名证书的 SHA-256 指纹。
bool po_mcp_identity(DWORD peer, DWORD stdio_owner, const WCHAR *path, WCHAR *exe,
                     WCHAR *publisher, BYTE *fingerprint) {
    if (peer) {
        if (!parent_image(peer, stdio_owner, path, exe)) return false;
        path = exe;
    } else if (wcscpy_s(exe, 32768, path)) return false;
    WINTRUST_FILE_INFO file = {sizeof(file)};
    file.pcwszFilePath = path;
    WINTRUST_DATA data = {sizeof(data)};
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    int result = 0;
    if (WinVerifyTrust(NULL, &action, &data) == ERROR_SUCCESS) {
        CRYPT_PROVIDER_DATA *provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        CRYPT_PROVIDER_SGNR *signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : NULL;
        if (signer && signer->csCertChain) {
            PCCERT_CONTEXT cert = signer->pasCertChain[0].pCert;
            DWORD bytes = 32;
            DWORD length = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, NULL, 0);
            result = length > 1 && length <= 256
                && CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, publisher, 256) == length
                && CertGetCertificateContextProperty(cert, CERT_SHA256_HASH_PROP_ID, fingerprint, &bytes)
                && bytes == 32;
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &action, &data);
    return result;
}
