#import <AppKit/AppKit.h>
#import <Security/Security.h>
#import <CoreGraphics/CoreGraphics.h>
#import <IOKit/ps/IOPowerSources.h>
#import <IOKit/ps/IOPSKeys.h>
#import <IOKit/IOKitLib.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <LocalAuthenticationEmbeddedUI/LocalAuthenticationEmbeddedUI.h>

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
static LAContext *embeddedTouchIdContext = nil;
static LAAuthenticationView *embeddedTouchIdView = nil;
static uint64_t embeddedTouchIdToken = 0;

static void stopEmbeddedTouchIdOnMain(void) {
    embeddedTouchIdToken += 1;
    if (embeddedTouchIdView) {
        [embeddedTouchIdView removeFromSuperview];
        embeddedTouchIdView = nil;
    }
    if (embeddedTouchIdContext) {
        LAContext *ctx = embeddedTouchIdContext;
        embeddedTouchIdContext = nil;
        [ctx invalidate];
    }
}

static void positionEmbeddedTouchId(NSWindow *window, LAAuthenticationView *view, double x, double y, double width, double height, double viewportHeight, bool dark) {
    NSView *host = window ? window.contentView : nil;
    if (!host || !view) return;
    view.appearance = [NSAppearance appearanceNamed:(dark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua)];
    NSSize sz = view.intrinsicContentSize;
    if (sz.width <= 0 || sz.height <= 0) sz = view.fittingSize;
    if (sz.width <= 0 || sz.height <= 0) sz = NSMakeSize(32, 32);
    CGFloat cx = x + (width - sz.width) * 0.5;
    CGFloat topY = y + (height - sz.height) * 0.5;
    // WebView 视口底边与 NSWindow.contentView 底边对齐，按 viewportHeight 自底向上换算可消除标题栏高度偏差。
    CGFloat vh = (viewportHeight > 0) ? viewportHeight : host.bounds.size.height;
    CGFloat cy = host.isFlipped ? ((host.bounds.size.height - vh) + topY) : (vh - topY - sz.height);
    view.frame = NSIntegralRect(NSMakeRect(cx, cy, sz.width, sz.height));
}

void po_watch_session(NSWindow *window, void *owner, POLockCallback callback) {
    // 系统先发锁屏通知，再经主队列显示锁屏界面。即使没人操作窗口也须锁库。
    void (^lock)(NSNotification *) = ^(__unused NSNotification *n){
        // 睡眠时 WebKit 可被挂起，先从原生窗口遮住内容，等前端清除表单后再显示。
        onMain(^{
            stopEmbeddedTouchIdOnMain();
            window.contentView.hidden = YES;
        });
        callback(owner);
    };
    [[NSDistributedNotificationCenter defaultCenter] addObserverForName:@"com.apple.screenIsLocked" object:nil queue:nil usingBlock:lock];
    NSNotificationCenter *workspace = NSWorkspace.sharedWorkspace.notificationCenter;
    [workspace addObserverForName:NSWorkspaceWillSleepNotification object:nil queue:nil usingBlock:lock];
    [workspace addObserverForName:NSWorkspaceSessionDidResignActiveNotification object:nil queue:nil usingBlock:lock];
    [NSNotificationCenter.defaultCenter addObserverForName:NSApplicationWillTerminateNotification object:nil queue:nil usingBlock:^(__unused NSNotification *n){ po_clear_clipboard(); }];
}

void po_watch_session_active(void *owner, POLockCallback callback) {
    void (^active)(NSNotification *) = ^(__unused NSNotification *n){
        callback(owner);
    };
    [[NSDistributedNotificationCenter defaultCenter] addObserverForName:@"com.apple.screenIsUnlocked" object:nil queue:nil usingBlock:active];
    NSNotificationCenter *workspace = NSWorkspace.sharedWorkspace.notificationCenter;
    [workspace addObserverForName:NSWorkspaceDidWakeNotification object:nil queue:nil usingBlock:active];
    [workspace addObserverForName:NSWorkspaceSessionDidBecomeActiveNotification object:nil queue:nil usingBlock:active];
}

bool po_system_prefers_english(void) {
    @autoreleasepool {
        NSString *lang = NSLocale.preferredLanguages.firstObject;
        return lang && [[lang lowercaseString] hasPrefix:@"en"];
    }
}

bool po_hardware_uuid(char *buffer, size_t capacity) {
    if (!buffer || capacity == 0) return false;
    @autoreleasepool {
        io_service_t expert = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("IOPlatformExpertDevice"));
        if (!expert) return false;
        CFTypeRef uuidRef = IORegistryEntryCreateCFProperty(expert, CFSTR(kIOPlatformUUIDKey), kCFAllocatorDefault, 0);
        IOObjectRelease(expert);
        if (!uuidRef) return false;
        NSString *uuid = CFBridgingRelease(uuidRef);
        if (![uuid isKindOfClass:[NSString class]] || uuid.length == 0) return false;
        const char *utf8 = [uuid UTF8String];
        if (!utf8) return false;
        size_t len = strlen(utf8);
        if (len + 1 > capacity) return false;
        memcpy(buffer, utf8, len + 1);
        return true;
    }
}

bool po_touch_id_available(void) {
    @autoreleasepool {
        LAContext *context = [[LAContext alloc] init];
        NSError *error = nil;
        BOOL can = [context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error];
        return can && context.biometryType == LABiometryTypeTouchID;
    }
}

int32_t po_touch_id_verify(const char *reason) {
    @autoreleasepool {
        LAContext *context = [[LAContext alloc] init];
        // 禁止回退到系统密码弹窗，确保仅通过 Touch ID 验证本机用户。
        context.localizedFallbackTitle = @"";
        NSError *error = nil;
        if (![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error]) {
            return error ? (int32_t)error.code : (int32_t)LAErrorBiometryNotAvailable;
        }
        NSString *prompt = (reason && reason[0])
            ? [NSString stringWithUTF8String:reason]
            : @"ProtoOrigin - 使用触控 ID 解锁协议库";
        if (!prompt || prompt.length == 0) {
            prompt = @"ProtoOrigin - 使用触控 ID 解锁协议库";
        }
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block int32_t code = 0;
        [context evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
                localizedReason:prompt
                          reply:^(BOOL success, NSError *evalError) {
            code = success ? 0 : (evalError ? (int32_t)evalError.code : (int32_t)LAErrorAuthenticationFailed);
            dispatch_semaphore_signal(sem);
        }];
        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        return code;
    }
}

typedef void (*POTouchIdCallback)(void *owner, int32_t code);

bool po_touch_id_embed_start(
    NSWindow *window,
    double x,
    double y,
    double width,
    double height,
    double viewportHeight,
    bool dark,
    const char *reason,
    void *owner,
    POTouchIdCallback callback
) {
    __block BOOL started = NO;
    @autoreleasepool {
        NSString *prompt = (reason && reason[0])
            ? [NSString stringWithUTF8String:reason]
            : @"ProtoOrigin - 使用触控 ID 解锁协议库";
        if (!prompt || prompt.length == 0) {
            prompt = @"ProtoOrigin - 使用触控 ID 解锁协议库";
        }
        onMain(^{
            stopEmbeddedTouchIdOnMain();
            NSView *host = window ? window.contentView : nil;
            if (!host) return;
            LAContext *context = [[LAContext alloc] init];
            context.localizedFallbackTitle = @"";
            NSError *error = nil;
            BOOL can = [context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error];
            if (!can || context.biometryType != LABiometryTypeTouchID) return;

            LAAuthenticationView *authView = [[LAAuthenticationView alloc] initWithContext:context controlSize:NSControlSizeSmall];
            authView.translatesAutoresizingMaskIntoConstraints = YES;
            positionEmbeddedTouchId(window, authView, x, y, width, height, viewportHeight, dark);
            [host addSubview:authView positioned:NSWindowAbove relativeTo:nil];
            embeddedTouchIdContext = context;
            embeddedTouchIdView = authView;
            uint64_t token = embeddedTouchIdToken;
            started = YES;

            [context evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
                    localizedReason:prompt
                              reply:^(BOOL success, NSError *evalError) {
                int32_t code = success ? 0 : (evalError ? (int32_t)evalError.code : (int32_t)LAErrorAuthenticationFailed);
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (embeddedTouchIdToken == token) {
                        if (embeddedTouchIdView) {
                            [embeddedTouchIdView removeFromSuperview];
                            embeddedTouchIdView = nil;
                        }
                        embeddedTouchIdContext = nil;
                    }
                    callback(owner, code);
                });
            }];
        });
    }
    return started;
}

void po_touch_id_embed_frame(NSWindow *window, double x, double y, double width, double height, double viewportHeight, bool dark) {
    onMain(^{
        if (window && embeddedTouchIdView) {
            positionEmbeddedTouchId(window, embeddedTouchIdView, x, y, width, height, viewportHeight, dark);
        }
    });
}

void po_touch_id_embed_stop(void) {
    onMain(^{
        stopEmbeddedTouchIdOnMain();
    });
}

#import <libproc.h>

static uint32_t bridgeParent(uint32_t peer, const char *path) {
    char actual[PROC_PIDPATHINFO_MAXSIZE];
    struct proc_bsdinfo info;
    if (!peer || proc_pidpath(peer, actual, sizeof(actual)) <= 0 || strcmp(actual, path)
        || proc_pidinfo(peer, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != sizeof(info)
        || info.pbi_uid != geteuid() || info.pbi_ppid <= 1) return 0;
    return info.pbi_ppid;
}

bool po_askpass_child(uint32_t peer, uint32_t ssh, const char *path) {
    return ssh > 1 && bridgeParent(peer, path) == ssh;
}

// 浏览文件时检查静态签名，接收请求时必须核对正在运行的直接父进程。
// 两条路径都取系统签名信息中的主程序，支持选择 .app 和独立可执行文件。
bool po_mcp_identity(uint32_t peer, const char *path, char *exe, char *identifier, char *team) {
    @autoreleasepool {
        SecCodeRef host = NULL;
        SecStaticCodeRef code = NULL;
        if (peer) {
            uint32_t parent = bridgeParent(peer, path);
            if (!parent) return false;
            NSDictionary *attrs = @{(__bridge NSString *)kSecGuestAttributePid: @(parent)};
            if (SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attrs,
                    kSecCSDefaultFlags, &host) != errSecSuccess) return false;
            if (SecCodeCopyStaticCode(host, kSecCSDefaultFlags, &code) != errSecSuccess) {
                CFRelease(host);
                return false;
            }
        } else {
            NSURL *url = [NSURL fileURLWithPath:[NSString stringWithUTF8String:path]];
            if (SecStaticCodeCreateWithPath((__bridge CFURLRef)url, kSecCSDefaultFlags, &code)
                    != errSecSuccess) return false;
        }
        SecRequirementRef req = NULL;
        CFDictionaryRef raw = NULL;
        bool valid = SecRequirementCreateWithString(CFSTR("anchor apple generic"), kSecCSDefaultFlags, &req) == errSecSuccess
            && (host ? SecCodeCheckValidity(host, kSecCSDefaultFlags, req)
                     : SecStaticCodeCheckValidity(code, kSecCSCheckAllArchitectures, req)) == errSecSuccess
            && SecCodeCopySigningInformation(code, kSecCSSigningInformation, &raw) == errSecSuccess;
        if (req) CFRelease(req);
        if (host) CFRelease(host);
        CFRelease(code);
        NSDictionary *details = CFBridgingRelease(raw);
        if (!valid) return false;
        NSURL *file = details[(__bridge NSString *)kSecCodeInfoMainExecutable];
        NSString *name = details[(__bridge NSString *)kSecCodeInfoIdentifier];
        NSString *signer = details[(__bridge NSString *)kSecCodeInfoTeamIdentifier];
        return file.isFileURL && name.length && signer.length
            && [file.path getCString:exe maxLength:4096 encoding:NSUTF8StringEncoding]
            && [name getCString:identifier maxLength:1024 encoding:NSUTF8StringEncoding]
            && [signer getCString:team maxLength:256 encoding:NSUTF8StringEncoding];
    }
}
