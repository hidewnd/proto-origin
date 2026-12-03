#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <wtsapi32.h>
#include <stdbool.h>
#include <stdint.h>
#include <limits.h>
#include <string.h>

int32_t po_battery_percent(bool *charging) {
    SYSTEM_POWER_STATUS power;
    if (!GetSystemPowerStatus(&power)) return -2;
    // 未知标志为 255，按位判断前先排除它，以免误报无电池或充电中。
    bool flags_known = power.BatteryFlag != BATTERY_FLAG_UNKNOWN;
    if (flags_known && (power.BatteryFlag & BATTERY_FLAG_NO_BATTERY)) return -1;
    if (power.BatteryLifePercent > 100) return -2;
    *charging = flags_known && (power.BatteryFlag & BATTERY_FLAG_CHARGING);
    return power.BatteryLifePercent;
}

// 窗口、子视图和剪贴板定时器都由 Tauri 主线程管理。
static struct {
    HWND window;
    HWND webview;
    void *owner;
    void (*lock)(void *);
    DWORD clipboard_sequence;
    bool owns_clipboard;
} session;
#define CLIPBOARD_TIMER ((UINT_PTR)&session.clipboard_sequence)

bool po_screen_locked(void) {
    LPWSTR buffer = NULL;
    DWORD size = 0;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
                                    WTSSessionInfoEx, &buffer, &size)) return true;
    WTSINFOEXW *info = (WTSINFOEXW *)buffer;
    bool unlocked = size >= sizeof(*info) && info->Level == 1 &&
        info->Data.WTSInfoExLevel1.SessionState == WTSActive &&
        info->Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_UNLOCK;
    WTSFreeMemory(buffer);
    return !unlocked;
}

void po_clear_clipboard(void) {
    if (!session.owns_clipboard) return;
    // 剪贴板被短暂占用时让窗口定时器重试，检查序号后才清理。
    if (!OpenClipboard(session.window)) return;
    if (GetClipboardSequenceNumber() != session.clipboard_sequence || EmptyClipboard()) {
        session.owns_clipboard = false;
        KillTimer(session.window, CLIPBOARD_TIMER);
    }
    CloseClipboard();
}

bool po_copy(const uint8_t *bytes, size_t length) {
    if (!session.window || length > INT_MAX || memchr(bytes, 0, length)) return false;
    int chars = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)bytes,
                                    (int)length, NULL, 0);
    if (length && !chars) return false;
    UINT concealed = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
    HGLOBAL marker = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(DWORD));
    HGLOBAL text = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, ((size_t)chars + 1) * sizeof(WCHAR));
    bool ok = false;
    if (!concealed || !marker || !text) goto done;
    WCHAR *destination = (WCHAR *)GlobalLock(text);
    if (!destination) goto done;
    if (chars) MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)bytes,
                                  (int)length, destination, chars);
    GlobalUnlock(text);
    if (!OpenClipboard(session.window)) goto done;
    if (EmptyClipboard() && SetClipboardData(concealed, marker)) {
        marker = NULL;
        if (SetTimer(session.window, CLIPBOARD_TIMER, 30000, NULL) && SetClipboardData(CF_UNICODETEXT, text)) {
            text = NULL;
            session.owns_clipboard = true;
            session.clipboard_sequence = GetClipboardSequenceNumber();
            ok = true;
        }
    }
    CloseClipboard();
done:
    if (marker) GlobalFree(marker);
    if (text) {
        void *data = GlobalLock(text);
        if (data) { SecureZeroMemory(data, GlobalSize(text)); GlobalUnlock(text); }
        GlobalFree(text);
    }
    return ok;
}

void po_show_locked_view(void) {
    if (session.webview) ShowWindow(session.webview, SW_SHOWNA);
}

static LRESULT CALLBACK session_proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam,
                                     UINT_PTR id, DWORD_PTR data) {
    (void)data;
    if ((message == WM_WTSSESSION_CHANGE &&
         (wparam == WTS_SESSION_LOCK || wparam == WTS_CONSOLE_DISCONNECT ||
          wparam == WTS_REMOTE_DISCONNECT || wparam == WTS_SESSION_LOGOFF)) ||
        (message == WM_POWERBROADCAST && wparam == PBT_APMSUSPEND)) {
        // WebView2 休眠期间可能延迟处理 JS，先遮住原生子窗口再通知核心清理。
        ShowWindow(session.webview, SW_HIDE);
        session.lock(session.owner);
    } else if (message == WM_TIMER && wparam == CLIPBOARD_TIMER) {
        po_clear_clipboard();
        if (session.owns_clipboard) SetTimer(hwnd, CLIPBOARD_TIMER, 250, NULL);
        return 0;
    } else if (message == WM_DESTROY) {
        po_clear_clipboard();
    } else if (message == WM_NCDESTROY) {
        WTSUnRegisterSessionNotification(hwnd);
        RemoveWindowSubclass(hwnd, session_proc, id);
        session.window = session.webview = NULL;
    }
    return DefSubclassProc(hwnd, message, wparam, lparam);
}

bool po_watch_session(HWND hwnd, void *owner, void (*callback)(void *)) {
    HWND webview = GetWindow(hwnd, GW_CHILD);
    if (!webview || !WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION)) return false;
    if (!SetWindowSubclass(hwnd, session_proc, (UINT_PTR)&session, 0)) {
        WTSUnRegisterSessionNotification(hwnd);
        return false;
    }
    session.window = hwnd;
    session.webview = webview;
    session.owner = owner;
    session.lock = callback;
    return true;
}

bool po_system_prefers_english(void) {
    WCHAR name[LOCALE_NAME_MAX_LENGTH];
    if (GetUserDefaultLocaleName(name, LOCALE_NAME_MAX_LENGTH) <= 0) return false;
    return (name[0] == L'e' || name[0] == L'E') && (name[1] == L'n' || name[1] == L'N') &&
           (name[2] == L'\0' || name[2] == L'-' || name[2] == L'_');
}
