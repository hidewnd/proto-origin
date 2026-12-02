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

DWORD po_create_pipe(const WCHAR *path, HANDLE *pipe) {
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
        // 保留首个实例句柄直到服务退出，阻止重复桌面进程接管同一端点。
        *pipe = CreateNamedPipeW(path, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1, 65536, 65536, 0, &attributes);
        if (*pipe == INVALID_HANDLE_VALUE) error = GetLastError();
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
