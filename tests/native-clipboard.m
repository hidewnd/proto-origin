// 此检查使用两个系统分配的独立粘贴板，用户的通用剪贴板不参与测试。
#import "../src-tauri/native/macos.m"

int main(void) {
    @autoreleasepool {
        NSPasteboard *untouched = [NSPasteboard pasteboardWithUniqueName];
        NSPasteboard *replaced = [NSPasteboard pasteboardWithUniqueName];
        static NSInteger first = -1, second = -1;
        NSString *sample = @"  fixture\nfinal line\n";
        if (!writeConcealed(untouched, sample, &first) || !writeConcealed(replaced, sample, &second)) return 1;
        if (![[untouched stringForType:NSPasteboardTypeString] isEqualToString:sample]) return 2;
        [replaced clearContents];
        [replaced setString:sample forType:NSPasteboardTypeString];
        NSDate *end = [NSDate dateWithTimeIntervalSinceNow:32.0];
        while (end.timeIntervalSinceNow > 0) {
            [[NSRunLoop mainRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.1]];
        }
        BOOL cleared = [untouched stringForType:NSPasteboardTypeString] == nil;
        BOOL preserved = [[replaced stringForType:NSPasteboardTypeString] isEqualToString:sample];
        [untouched releaseGlobally];
        [replaced releaseGlobally];
        if (!cleared || !preserved) return 3;
        puts("PASS: exact multiline value, 30-second expiry, later identical user copy preserved");
    }
    return 0;
}
