#import <AppKit/AppKit.h>
#import <Security/Security.h>
#import <CoreGraphics/CoreGraphics.h>
#import <IOKit/ps/IOPowerSources.h>
#import <IOKit/ps/IOPSKeys.h>

int32_t po_battery_percent(bool *charging) {
    @autoreleasepool {
        id snapshot = CFBridgingRelease(IOPSCopyPowerSourcesInfo());
        if (!snapshot) return -2;
        NSArray *sources = CFBridgingRelease(IOPSCopyPowerSourcesList((__bridge CFTypeRef)snapshot));
        if (!sources) return -2;
        for (id source in sources) {
            NSDictionary *info = (__bridge NSDictionary *)IOPSGetPowerSourceDescription(
                (__bridge CFTypeRef)snapshot, (__bridge CFTypeRef)source);
            if (!info) return -2;
            // 外接 UPS 也在系统电源列表中，状态栏只显示本机电池。
            if (![info[@kIOPSTypeKey] isEqual:@kIOPSInternalBatteryType] ||
                ![info[@kIOPSIsPresentKey] boolValue]) continue;
            NSNumber *current = info[@kIOPSCurrentCapacityKey];
            int64_t maximum = [info[@kIOPSMaxCapacityKey] longLongValue];
            int64_t level = current.longLongValue;
            if (!current || maximum <= 0 || level < 0 || level > maximum) return -2;
            *charging = [info[@kIOPSIsChargingKey] boolValue];
            return (int32_t)((level * 100 + maximum / 2) / maximum);
        }
        return -1;
    }
}

static NSInteger ownedChange = -1;
static void onMain(dispatch_block_t work) {
    if (NSThread.isMainThread) work(); else dispatch_sync(dispatch_get_main_queue(), work);
}

static const int64_t clipboardLifetime = 30 * NSEC_PER_SEC;
static BOOL writeConcealed(NSPasteboard *p, NSString *value, NSInteger *owner) {
    [p clearContents];
    NSPasteboardItem *item = [NSPasteboardItem new];
    [item setString:value forType:NSPasteboardTypeString];
    [item setData:[NSData data] forType:@"org.nspasteboard.ConcealedType"];
    if (![p writeObjects:@[item]]) return NO;
    NSInteger stamp = p.changeCount;
    *owner = stamp;
    // 用户随后复制相同文本时 changeCount 也会变化，不能按字符串相等清空。
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, clipboardLifetime), dispatch_get_main_queue(), ^{
        if (*owner == stamp && p.changeCount == stamp) { [p clearContents]; *owner = -1; }
    });
    return YES;
}
void po_clear_clipboard(void) {
    onMain(^{
        NSPasteboard *p = NSPasteboard.generalPasteboard;
        if (ownedChange >= 0 && p.changeCount == ownedChange) [p clearContents];
        ownedChange = -1;
    });
}
bool po_copy(const uint8_t *bytes, size_t count) {
    __block BOOL ok = NO;
    @autoreleasepool {
        NSString *value = [[NSString alloc] initWithBytes:bytes length:count encoding:NSUTF8StringEncoding];
        if (!value) return false;
        onMain(^{ ok = writeConcealed(NSPasteboard.generalPasteboard, value, &ownedChange); });
    }
    return ok;
}

static NSDictionary *keyQuery(const char *service, const char *account) {
    return @{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
             (__bridge id)kSecAttrService:[NSString stringWithUTF8String:service],
             (__bridge id)kSecAttrAccount:[NSString stringWithUTF8String:account]};
}
int32_t po_key_get(const char *service, const char *account, void **bytes, size_t *length) {
    @autoreleasepool {
        NSMutableDictionary *q = [keyQuery(service, account) mutableCopy];
        q[(__bridge id)kSecReturnData] = @YES;
        q[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
        CFTypeRef found = NULL;
        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)q, &found);
        if (status != errSecSuccess) return status;
        NSData *data = CFBridgingRelease(found);
        *length = data.length;
        *bytes = malloc(MAX(1, data.length));
        if (!*bytes) return errSecAllocate;
        if (data.length) memcpy(*bytes, data.bytes, data.length);
        return errSecSuccess;
    }
}
int32_t po_key_set(const char *service, const char *account, const uint8_t *bytes, size_t length) {
    @autoreleasepool {
        NSDictionary *q = keyQuery(service, account);
        NSDictionary *value = @{(__bridge id)kSecValueData:[NSData dataWithBytes:bytes length:length]};
        OSStatus updated = SecItemUpdate((__bridge CFDictionaryRef)q, (__bridge CFDictionaryRef)value);
        if (updated != errSecItemNotFound) return updated;
        NSMutableDictionary *insert = [q mutableCopy];
        [insert addEntriesFromDictionary:value];
        insert[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
        return SecItemAdd((__bridge CFDictionaryRef)insert, NULL);
    }
}
int32_t po_key_delete(const char *service, const char *account) {
    @autoreleasepool {return SecItemDelete((__bridge CFDictionaryRef)keyQuery(service, account));}
}

static BOOL sessionLocked(void) {
    NSDictionary *session = CFBridgingRelease(CGSessionCopyCurrentDictionary());
    return [session[@"CGSSessionScreenIsLocked"] boolValue];
}
bool po_screen_locked(void) { @autoreleasepool { return sessionLocked(); } }

void po_show_locked_view(NSWindow *window) {
    onMain(^{ window.contentView.hidden = NO; });
}

typedef void (*POLockCallback)(void *);
void po_watch_session(NSWindow *window, void *owner, POLockCallback callback) {
    // 系统先发锁屏通知，再经主队列显示锁屏界面。即使没人操作窗口也须锁库。
    void (^lock)(NSNotification *) = ^(__unused NSNotification *n){
        // 睡眠时 WebKit 可被挂起，先从原生窗口遮住内容，等前端清除表单后再显示。
        onMain(^{ window.contentView.hidden = YES; });
        callback(owner);
    };
    [[NSDistributedNotificationCenter defaultCenter] addObserverForName:@"com.apple.screenIsLocked" object:nil queue:nil usingBlock:lock];
    NSNotificationCenter *workspace = NSWorkspace.sharedWorkspace.notificationCenter;
    [workspace addObserverForName:NSWorkspaceWillSleepNotification object:nil queue:nil usingBlock:lock];
    [workspace addObserverForName:NSWorkspaceSessionDidResignActiveNotification object:nil queue:nil usingBlock:lock];
    [NSNotificationCenter.defaultCenter addObserverForName:NSApplicationWillTerminateNotification object:nil queue:nil usingBlock:^(__unused NSNotification *n){ po_clear_clipboard(); }];
}

bool po_system_prefers_english(void) {
    @autoreleasepool {
        NSString *lang = NSLocale.preferredLanguages.firstObject;
        return lang && [[lang lowercaseString] hasPrefix:@"en"];
    }
}
