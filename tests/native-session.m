#import <AppKit/AppKit.h>
#include <stdio.h>
#include <stdlib.h>

typedef void (*POLockCallback)(void *);
extern void po_watch_session(NSWindow *window, void *owner, POLockCallback callback);
extern void po_show_locked_view(NSWindow *window);

static void didLock(void *owner) {
    (*(unsigned *)owner)++;
}

int main(void) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        NSWindow *window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,240,100)
            styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
        NSStatusItem *tray = [NSStatusBar.systemStatusBar statusItemWithLength:NSSquareStatusItemLength];
        tray.button.title = @"P";
        NSView *trayView = tray.button.window.contentView;
        if (!trayView) return EXIT_FAILURE;
        unsigned count = 0;
        po_watch_session(window, &count, didLock);
        NSNotificationCenter *center = NSWorkspace.sharedWorkspace.notificationCenter;
        // 只在此进程派发通知，验证 WebView 宿主窗口的遮盖顺序，不干扰用户会话。
        [center postNotificationName:NSWorkspaceSessionDidResignActiveNotification object:nil];
        if (count != 1 || !window.contentView.hidden || trayView.hidden) return EXIT_FAILURE;
        po_show_locked_view(window);
        if (window.contentView.hidden) return EXIT_FAILURE;
        [center postNotificationName:NSWorkspaceWillSleepNotification object:nil];
        if (count != 2 || !window.contentView.hidden || trayView.hidden) return EXIT_FAILURE;
        puts("PASS: session inactive and sleep callbacks hid native window; locked view acknowledged");
    }
    return EXIT_SUCCESS;
}
