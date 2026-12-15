// DriveKey — unofficial unlocker for WD Security password-protected drives (My Passport etc.)
// Native on Apple Silicon and Intel. Not affiliated with or endorsed by Western Digital.
// WD Security（My Passport など）のロック解除アプリ。WD Drive Unlock 2.0.0.45 の動作を解析して再実装したもの。
//
// 仕組み:
//   1. IORegistry から WD 製(USB VID 0x1058)の SCSI パススルー可能なノード
//      （SES デバイス or 仮想CD "WD Unlocker"）を探す
//   2. SCSITaskDeviceInterface で排他アクセスを取得
//   3. C0 45 ... : 暗号化ステータス取得
//      D8 ...    : Handy Store ブロック1 からソルト・反復回数・ヒントを取得
//      C1 E1 ... : SHA-256 で「ソルト+パスワード(UTF-16LE)」を反復ハッシュした値を送って解除
//   CDB の byte6 に対象 LUN を入れるのは WD 純正アプリと同じ。

#import <Cocoa/Cocoa.h>
#import <IOKit/IOKitLib.h>
#import <IOKit/IOCFPlugIn.h>
#import <IOKit/scsi/SCSITaskLib.h>
#import <CommonCrypto/CommonDigest.h>
#include <readpassphrase.h>

#define WD_USB_VENDOR 0x1058

#ifndef APP_NAME
#define APP_NAME DriveKey
#endif
#define _STR(x) #x
#define STR(x) _STR(x)
#define APP_NAME_STR STR(APP_NAME)

static BOOL UseJapanese(void) {
    static BOOL ja; static dispatch_once_t once;
    dispatch_once(&once, ^{ ja = [NSLocale.preferredLanguages.firstObject hasPrefix:@"ja"]; });
    return ja;
}
static inline NSString *L(NSString *ja, NSString *en) { return UseJapanese() ? ja : en; }


#pragma mark - 検出

typedef NS_ENUM(NSInteger, WDPath) { WDPathSCSITask, WDPathMMC };

@interface WDCandidate : NSObject
@property (nonatomic) io_service_t service;
@property (nonatomic) WDPath path;
@property (nonatomic, copy) NSString *name;
@end
@implementation WDCandidate
- (void)dealloc { if (_service) IOObjectRelease(_service); }
@end

static CFTypeRef SearchProp(io_registry_entry_t e, CFStringRef key, IOOptionBits opts) {
    return IORegistryEntrySearchCFProperty(e, kIOServicePlane, key, kCFAllocatorDefault, opts);
}

static NSString *SearchString(io_registry_entry_t e, CFStringRef key, IOOptionBits opts) {
    CFTypeRef v = SearchProp(e, key, opts);
    if (!v) return nil;
    id o = CFBridgingRelease(v);
    if (![o isKindOfClass:NSString.class]) return nil;
    return [o stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
}

static BOOL IsWD(io_registry_entry_t e) {
    const IOOptionBits up = kIORegistryIterateRecursively | kIORegistryIterateParents;
    CFTypeRef v = SearchProp(e, CFSTR("idVendor"), up);
    if (v) {
        BOOL wd = NO;
        if (CFGetTypeID(v) == CFNumberGetTypeID()) {
            int n = 0; CFNumberGetValue(v, kCFNumberIntType, &n); wd = (n == WD_USB_VENDOR);
        }
        CFRelease(v);
        if (wd) return YES;
    }
    NSString *vend = SearchString(e, CFSTR("Vendor Identification"), up);
    return [vend.uppercaseString hasPrefix:@"WD"];
}

static NSString *ProductName(io_registry_entry_t e) {
    const IOOptionBits up = kIORegistryIterateRecursively | kIORegistryIterateParents;
    NSString *n = SearchString(e, CFSTR("USB Product Name"), up);
    if (!n.length) n = SearchString(e, CFSTR("kUSBProductString"), up);
    if (!n.length) n = SearchString(e, CFSTR("Product Identification"), up);
    return n.length ? n : L(@"WD ドライブ", @"WD drive");
}

static NSString *WholeDiskBSDName(io_registry_entry_t e) {
    NSString *b = SearchString(e, CFSTR("BSD Name"), kIORegistryIterateRecursively);
    if (!b.length) return nil;
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"^disk[0-9]+" options:0 error:nil];
    NSTextCheckingResult *m = [re firstMatchInString:b options:0 range:NSMakeRange(0, b.length)];
    return m ? [b substringWithRange:m.range] : nil;
}

static BOOL KeysContain(NSDictionary *d, NSString *uuid) {
    for (id k in d) if ([k isKindOfClass:NSString.class] && [[k uppercaseString] isEqualToString:uuid]) return YES;
    return NO;
}

// SES 系（アンマウント不要）を先に、仮想CD系を後に返す
static NSArray<WDCandidate *> *FindCandidates(void) {
    NSMutableArray *ses = [NSMutableArray array], *cd = [NSMutableArray array];
    NSString *taskKey = [CFBridgingRelease(CFUUIDCreateString(NULL, kIOSCSITaskDeviceUserClientTypeID)) uppercaseString];
    NSString *mmcKey  = [CFBridgingRelease(CFUUIDCreateString(NULL, kIOMMCDeviceUserClientTypeID)) uppercaseString];
    io_iterator_t it = 0;
    if (IORegistryCreateIterator(kIOMainPortDefault, kIOServicePlane, kIORegistryIterateRecursively, &it) != KERN_SUCCESS)
        return @[];
    io_registry_entry_t e;
    while ((e = IOIteratorNext(it))) {
        CFTypeRef t = IORegistryEntryCreateCFProperty(e, CFSTR("IOCFPlugInTypes"), kCFAllocatorDefault, 0);
        if (t) {
            id d = CFBridgingRelease(t);
            if ([d isKindOfClass:NSDictionary.class]) {
                BOOL hasTask = KeysContain(d, taskKey), hasMMC = KeysContain(d, mmcKey);
                if ((hasTask || hasMMC) && IsWD(e)) {
                    WDCandidate *c = [WDCandidate new];
                    IOObjectRetain(e);
                    c.service = e;
                    c.path = hasMMC ? WDPathMMC : WDPathSCSITask;
                    c.name = ProductName(e);
                    BOOL isCD = hasMMC || IOObjectConformsTo(e, "IOSCSIPeripheralDeviceType05");
                    [(isCD ? cd : ses) addObject:c];
                }
            }
        }
        IOObjectRelease(e);
    }
    IOObjectRelease(it);
    return [ses arrayByAddingObjectsFromArray:cd];
}

static BOOL RunDiskutil(NSArray<NSString *> *args) {
    NSTask *t = [NSTask new];
    t.executableURL = [NSURL fileURLWithPath:@"/usr/sbin/diskutil"];
    t.arguments = args;
    t.standardOutput = [NSPipe pipe];
    t.standardError = [NSPipe pipe];
    if (![t launchAndReturnError:nil]) return NO;
    [t waitUntilExit];
    return t.terminationStatus == 0;
}

#pragma mark - SCSI セッション

@interface WDSession : NSObject
- (instancetype)initWithCandidate:(WDCandidate *)c error:(NSString **)err;
- (IOReturn)cdb:(const uint8_t *)cdb data:(void *)buf length:(UInt32)n dir:(UInt8)dir
     taskStatus:(SCSITaskStatus *)ts sense:(SCSI_Sense_Data *)sense;
- (void)close;
@end

@implementation WDSession {
    IOCFPlugInInterface **_plugin;
    MMCDeviceInterface **_mmc;
    SCSITaskDeviceInterface **_dev;
    BOOL _exclusive;
}

- (instancetype)initWithCandidate:(WDCandidate *)c error:(NSString **)err {
    if (!(self = [super init])) return nil;
    SInt32 score = 0;
    CFUUIDRef type = (c.path == WDPathMMC) ? kIOMMCDeviceUserClientTypeID : kIOSCSITaskDeviceUserClientTypeID;
    IOReturn kr = IOCreatePlugInInterfaceForService(c.service, type, kIOCFPlugInInterfaceID, &_plugin, &score);
    if (kr != kIOReturnSuccess || !_plugin) {
        if (err) *err = [NSString stringWithFormat:L(@"プラグイン作成失敗 (0x%08x)", @"Could not create the plug-in (0x%08x)"), kr];
        return nil;
    }
    HRESULT hr;
    if (c.path == WDPathMMC) {
        hr = (*_plugin)->QueryInterface(_plugin, CFUUIDGetUUIDBytes(kIOMMCDeviceInterfaceID), (LPVOID *)&_mmc);
        if (hr == S_OK && _mmc) _dev = (*_mmc)->GetSCSITaskDeviceInterface(_mmc);
    } else {
        hr = (*_plugin)->QueryInterface(_plugin, CFUUIDGetUUIDBytes(kIOSCSITaskDeviceInterfaceID), (LPVOID *)&_dev);
    }
    if (!_dev) {
        if (err) *err = [NSString stringWithFormat:L(@"SCSIインターフェース取得失敗 (0x%08x)", @"Could not get the SCSI interface (0x%08x)"), (int)hr];
        [self close];
        return nil;
    }
    for (int i = 0; i < 10; i++) {
        kr = (*_dev)->ObtainExclusiveAccess(_dev);
        if (kr == kIOReturnSuccess) break;
        usleep(300000);
    }
    if (kr != kIOReturnSuccess) {
        if (err) *err = [NSString stringWithFormat:L(@"排他アクセス取得失敗 (0x%08x)", @"Could not get exclusive access (0x%08x)"), kr];
        [self close];
        return nil;
    }
    _exclusive = YES;
    return self;
}

- (IOReturn)cdb:(const uint8_t *)cdb data:(void *)buf length:(UInt32)n dir:(UInt8)dir
     taskStatus:(SCSITaskStatus *)ts sense:(SCSI_Sense_Data *)sense {
    SCSITaskInterface **task = (*_dev)->CreateSCSITask(_dev);
    if (!task) return kIOReturnNoMemory;
    UInt8 c[10]; memcpy(c, cdb, 10);
    IOReturn kr = (*task)->SetCommandDescriptorBlock(task, c, 10);
    if (kr == kIOReturnSuccess && n > 0) {
        IOVirtualRange r;
        r.address = (IOVirtualAddress)(uintptr_t)buf;
        r.length = n;
        kr = (*task)->SetScatterGatherEntries(task, &r, 1, n, dir);
    }
    if (kr == kIOReturnSuccess) kr = (*task)->SetTimeoutDuration(task, 15000);
    if (kr == kIOReturnSuccess) {
        UInt64 xfer = 0;
        memset(sense, 0, sizeof(*sense));
        *ts = kSCSITaskStatus_No_Status;
        kr = (*task)->ExecuteTaskSync(task, sense, ts, &xfer);
    }
    (*task)->Release(task);
    return kr;
}

- (void)close {
    if (_dev) {
        if (_exclusive) (*_dev)->ReleaseExclusiveAccess(_dev);
        (*_dev)->Release(_dev);
        _dev = NULL; _exclusive = NO;
    }
    if (_mmc) { (*_mmc)->Release(_mmc); _mmc = NULL; }
    if (_plugin) { IODestroyPlugInInterface(_plugin); _plugin = NULL; }
}

- (void)dealloc { [self close]; }
@end

#pragma mark - WD Security ロジック

@interface WDInfo : NSObject
@property (nonatomic) BOOL found, ok, unlocked;
@property (nonatomic) int state;                 // -1 = 不明
@property (nonatomic, copy) NSString *name, *hint, *message, *via;
@end
@implementation WDInfo
- (instancetype)init { if ((self = [super init])) _state = -1; return self; }
@end

static NSString *StateText(int s) {
    switch (s) {
        case 0x00: return L(@"パスワード未設定（ロックなし）", @"No password set (not locked)");
        case 0x01: return L(@"ロック中", @"Locked");
        case 0x02: return L(@"ロック解除済み", @"Unlocked");
        case 0x06: return L(@"ロック中（試行回数超過：一度抜き差しが必要）", @"Locked (too many attempts: reconnect the drive)");
        case 0x07: return L(@"暗号鍵なし", @"No encryption key");
        case -1:   return L(@"不明", @"Unknown");
        default:   return [NSString stringWithFormat:L(@"不明な状態 (0x%02x)", @"Unknown state (0x%02x)"), s];
    }
}

static NSString *UTF16LE(const uint8_t *p, size_t n) {
    size_t m = 0;
    while (m + 1 < n && !(p[m] == 0 && p[m + 1] == 0)) m += 2;
    NSString *s = [[NSString alloc] initWithBytes:p length:m encoding:NSUTF16LittleEndianStringEncoding];
    return s ?: @"";
}

static void CookPassword(NSString *salt, NSString *pw, uint32_t iter, uint8_t out[32]) {
    NSData *d = [[salt stringByAppendingString:pw] dataUsingEncoding:NSUTF16LittleEndianStringEncoding];
    uint8_t a[CC_SHA256_DIGEST_LENGTH], b[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(d.bytes, (CC_LONG)d.length, a);
    for (uint32_t i = 1; i < iter; i++) { CC_SHA256(a, 32, b); memcpy(a, b, 32); }
    memcpy(out, a, 32);
    memset_s(a, 32, 0, 32); memset_s(b, 32, 0, 32);
}

static BOOL ReadStatus(WDSession *s, int lun, uint8_t st[0x20]) {
    uint8_t cdb[10] = {0xC0, 0x45, 0, 0, 0, 0, (uint8_t)lun, 0, 0x20, 0};
    SCSITaskStatus ts; SCSI_Sense_Data sense;
    memset(st, 0, 0x20);
    IOReturn kr = [s cdb:cdb data:st length:0x20 dir:kSCSIDataTransfer_FromTargetToInitiator taskStatus:&ts sense:&sense];
    return kr == kIOReturnSuccess && ts == kSCSITaskStatus_GOOD && st[0] == 0x45;
}

// password が nil ならステータス取得のみ。それ以外はロック解除を試みる。
static WDInfo *WDRun(NSString *password) {
    WDInfo *info = [WDInfo new];
    NSArray<WDCandidate *> *cands = FindCandidates();
    if (!cands.count) {
        info.message = L(@"WD のドライブが見つかりません。接続を確認してください。", @"No WD drive found. Check the connection.");
        return info;
    }
    info.found = YES;
    NSMutableArray *errs = [NSMutableArray array];

    for (WDCandidate *c in cands) {
        info.name = c.name;
        BOOL isCD = (c.path == WDPathMMC) || IOObjectConformsTo(c.service, "IOSCSIPeripheralDeviceType05");
        if (isCD) {
            NSString *bsd = WholeDiskBSDName(c.service);
            if (bsd && !RunDiskutil(@[@"unmountDisk", bsd])) RunDiskutil(@[@"unmountDisk", @"force", bsd]);
        }
        NSString *err = nil;
        WDSession *s = [[WDSession alloc] initWithCandidate:c error:&err];
        if (!s) { [errs addObject:[NSString stringWithFormat:@"%@: %@", isCD ? L(@"仮想CD", @"virtual CD") : @"SES", err]]; continue; }

        int lun = -1; uint8_t st[0x20];
        for (int l = 0; l < 4; l++) if (ReadStatus(s, l, st)) { lun = l; break; }
        if (lun < 0) {
            [s close];
            [errs addObject:[NSString stringWithFormat:L(@"%@: 暗号化ステータスを取得できませんでした", @"%@: could not read the encryption status"), isCD ? L(@"仮想CD", @"virtual CD") : @"SES"]];
            continue;
        }
        info.via = [NSString stringWithFormat:L(@"%@経由 / LUN %d", @"via %@ / LUN %d"), isCD ? L(@"仮想CD", @"virtual CD") : @"SES", lun];
        info.state = st[3];
        int pwlen = (st[6] << 8) | st[7];
        if (pwlen <= 0 || pwlen > 32) pwlen = 32;

        // Handy Store ブロック1: ソルト・反復回数・ヒント
        NSString *salt = @"WDC.";
        uint32_t iter = 1000;
        uint8_t hs[512] = {0};
        uint8_t hcdb[10] = {0xD8, 0, 0, 0, 0, 1, (uint8_t)lun, 0, 1, 0};
        SCSITaskStatus ts; SCSI_Sense_Data sense;
        if ([s cdb:hcdb data:hs length:512 dir:kSCSIDataTransfer_FromTargetToInitiator taskStatus:&ts sense:&sense] == kIOReturnSuccess
            && ts == kSCSITaskStatus_GOOD && hs[0] == 0x00 && hs[1] == 0x01 && hs[2] == 'D' && hs[3] == 'W') {
            uint32_t n = hs[8] | (hs[9] << 8) | (hs[10] << 16) | ((uint32_t)hs[11] << 24);
            if (n > 0 && n < 10000000) iter = n;
            NSString *sl = UTF16LE(hs + 12, 8);
            if (sl.length) salt = sl;
            info.hint = UTF16LE(hs + 24, 202);
        }

        if (!password) { info.ok = YES; [s close]; return info; }

        if (info.state == 0x00 || info.state == 0x02) {
            info.ok = info.unlocked = YES;
            info.message = L(@"このドライブはすでにロックされていません。", @"This drive is not locked.");
            [s close]; return info;
        }
        if (info.state == 0x06) {
            info.message = L(@"パスワードの試行回数が上限に達しています。ドライブを一度抜き差ししてから再度お試しください。", @"Too many failed attempts. Unplug and reconnect the drive, then try again.");
            [s close]; return info;
        }
        if (info.state != 0x01) {
            info.message = [NSString stringWithFormat:L(@"ロック解除できない状態です: %@", @"The drive cannot be unlocked in this state: %@"), StateText(info.state)];
            [s close]; return info;
        }

        uint8_t blk[40] = {0};
        blk[0] = 0x45;
        blk[6] = (uint8_t)(pwlen >> 8);
        blk[7] = (uint8_t)(pwlen & 0xFF);
        CookPassword(salt, password, iter, blk + 8);
        uint8_t ucdb[10] = {0xC1, 0xE1, 0, 0, 0, 0, (uint8_t)lun, 0, 0x28, 0};
        IOReturn kr = [s cdb:ucdb data:blk length:sizeof(blk) dir:kSCSIDataTransfer_FromInitiatorToTarget taskStatus:&ts sense:&sense];
        memset_s(blk, sizeof(blk), 0, sizeof(blk));

        BOOL good = (kr == kIOReturnSuccess && ts == kSCSITaskStatus_GOOD);
        if (ReadStatus(s, lun, st)) info.state = st[3];
        [s close];

        if (good || info.state == 0x02) {
            info.ok = info.unlocked = YES;
            info.message = L(@"ロックを解除しました。数秒〜十数秒でディスクがマウントされます。", @"Unlocked. The disk will mount in a few seconds.");
        } else if (info.state == 0x06) {
            info.message = L(@"パスワードが違います。試行回数の上限に達したため、ドライブを一度抜き差ししてください。", @"Wrong password. The attempt limit has been reached; unplug and reconnect the drive.");
        } else if (ts == kSCSITaskStatus_CHECK_CONDITION) {
            info.message = L(@"パスワードが違います。", @"Wrong password.");
        } else {
            info.message = [NSString stringWithFormat:L(@"ロック解除に失敗しました (IOReturn 0x%08x / status 0x%02x / sense %X/%02X/%02X)", @"Unlock failed (IOReturn 0x%08x / status 0x%02x / sense %X/%02X/%02X)"),
                            kr, (int)ts, sense.SENSE_KEY & 0x0F, sense.ADDITIONAL_SENSE_CODE, sense.ADDITIONAL_SENSE_CODE_QUALIFIER];
        }
        return info;
    }
    info.message = [L(@"ドライブと通信できませんでした。\n", @"Could not talk to the drive.\n") stringByAppendingString:[errs componentsJoinedByString:@"\n"]];
    return info;
}

#pragma mark - CLI

static void PrintInfo(WDInfo *i) {
    printf("%s: %s\n", L(@"ドライブ", @"Drive  ").UTF8String, (i.name ?: @"-").UTF8String);
    if (i.via) printf("%s: %s\n", L(@"経路    ", @"Path   ").UTF8String, i.via.UTF8String);
    printf("%s: %s\n", L(@"状態    ", @"Status ").UTF8String, StateText(i.state).UTF8String);
    if (i.hint.length) printf("%s: %s\n", L(@"ヒント  ", @"Hint   ").UTF8String, i.hint.UTF8String);
    if (i.message.length) printf("%s\n", i.message.UTF8String);
}

static int RunCLI(const char *cmd) {
    if (strcmp(cmd, "--version") == 0) {
        NSString *v = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"dev";
        printf("%s %s\n", APP_NAME_STR, v.UTF8String); return 0;
    }
    if (strcmp(cmd, "--status") == 0) {
        WDInfo *i = WDRun(nil);
        PrintInfo(i);
        return i.ok ? 0 : 1;
    }
    if (strcmp(cmd, "--unlock") == 0) {
        WDInfo *i = WDRun(nil);
        PrintInfo(i);
        if (!i.ok) return 1;
        if (i.state != 0x01) return i.state == 0x02 || i.state == 0x00 ? 0 : 1;
        char buf[512];
        if (!readpassphrase(UseJapanese() ? "パスワード: " : "Password: ", buf, sizeof(buf), RPP_REQUIRE_TTY)) return 1;
        NSString *pw = [NSString stringWithUTF8String:buf];
        memset_s(buf, sizeof(buf), 0, sizeof(buf));
        if (!pw) { fprintf(stderr, "%s\n", L(@"パスワードの文字コードが不正です", @"Invalid password encoding").UTF8String); return 1; }
        WDInfo *r = WDRun(pw);
        printf("%s\n", r.message.UTF8String);
        return r.unlocked ? 0 : 1;
    }
    printf("%s", L(@"使い方: " APP_NAME_STR " [--status | --unlock | --version]\n  引数なしで起動すると GUI を表示します。\n", @"Usage: " APP_NAME_STR " [--status | --unlock | --version]\n  Run without arguments to open the GUI.\n").UTF8String);
    return strcmp(cmd, "--help") == 0 ? 0 : 1;
}

#pragma mark - GUI

@interface AppDelegate : NSObject <NSApplicationDelegate>
@end

@implementation AppDelegate {
    NSWindow *_win;
    NSTextField *_drive, *_state, *_hint, *_msg;
    NSSecureTextField *_pw;
    NSButton *_unlock, *_rescan;
    NSProgressIndicator *_spin;
    NSTimer *_poll;
    BOOL _busy;
}

static NSTextField *Label(NSRect f, CGFloat size, BOOL bold) {
    NSTextField *t = [NSTextField labelWithString:@""];
    t.frame = f;
    t.font = bold ? [NSFont boldSystemFontOfSize:size] : [NSFont systemFontOfSize:size];
    t.lineBreakMode = NSLineBreakByWordWrapping;
    t.maximumNumberOfLines = 0;
    return t;
}

- (void)buildMenu {
    NSMenu *bar = [NSMenu new];
    NSMenuItem *appItem = [NSMenuItem new]; [bar addItem:appItem];
    NSMenu *app = [NSMenu new];
    [app addItemWithTitle:L(@APP_NAME_STR " を終了", @"Quit " APP_NAME_STR) action:@selector(terminate:) keyEquivalent:@"q"];
    appItem.submenu = app;
    NSMenuItem *editItem = [NSMenuItem new]; [bar addItem:editItem];
    NSMenu *edit = [[NSMenu alloc] initWithTitle:L(@"編集", @"Edit")];
    [edit addItemWithTitle:L(@"カット", @"Cut") action:@selector(cut:) keyEquivalent:@"x"];
    [edit addItemWithTitle:L(@"コピー", @"Copy") action:@selector(copy:) keyEquivalent:@"c"];
    [edit addItemWithTitle:L(@"ペースト", @"Paste") action:@selector(paste:) keyEquivalent:@"v"];
    [edit addItemWithTitle:L(@"すべてを選択", @"Select All") action:@selector(selectAll:) keyEquivalent:@"a"];
    editItem.submenu = edit;
    NSApp.mainMenu = bar;
}

- (void)applicationDidFinishLaunching:(NSNotification *)n {
    [self buildMenu];
    _win = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 480, 290)
                                       styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable
                                         backing:NSBackingStoreBuffered defer:NO];
    _win.title = @APP_NAME_STR;
    NSView *v = _win.contentView;

    NSImageView *icon = [NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:@"lock.fill" accessibilityDescription:nil]];
    icon.frame = NSMakeRect(24, 214, 48, 48);
    icon.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:34 weight:NSFontWeightRegular];
    [v addSubview:icon];

    _drive = Label(NSMakeRect(84, 238, 372, 22), 15, YES);
    _state = Label(NSMakeRect(84, 216, 372, 18), 12, NO);
    _hint  = Label(NSMakeRect(24, 180, 432, 30), 12, NO);
    _hint.textColor = NSColor.secondaryLabelColor;
    [v addSubview:_drive]; [v addSubview:_state]; [v addSubview:_hint];

    _pw = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(24, 140, 432, 26)];
    _pw.placeholderString = L(@"パスワード", @"Password");
    _pw.target = self; _pw.action = @selector(doUnlock:);
    [v addSubview:_pw];

    _msg = Label(NSMakeRect(24, 62, 432, 66), 12, NO);
    [v addSubview:_msg];

    _spin = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect(24, 22, 16, 16)];
    _spin.style = NSProgressIndicatorStyleSpinning; _spin.controlSize = NSControlSizeSmall;
    _spin.displayedWhenStopped = NO;
    [v addSubview:_spin];

    _rescan = [NSButton buttonWithTitle:L(@"再検出", @"Rescan") target:self action:@selector(refresh:)];
    _rescan.frame = NSMakeRect(250, 14, 100, 32);
    [v addSubview:_rescan];
    _unlock = [NSButton buttonWithTitle:L(@"ロック解除", @"Unlock") target:self action:@selector(doUnlock:)];
    _unlock.frame = NSMakeRect(356, 14, 100, 32);
    _unlock.keyEquivalent = @"\r";
    [v addSubview:_unlock];

    [_win center];
    [_win makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
    [self refresh:nil];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)a { return YES; }

- (void)setBusy:(BOOL)b {
    _busy = b;
    _unlock.enabled = _rescan.enabled = _pw.enabled = !b;
    b ? [_spin startAnimation:nil] : [_spin stopAnimation:nil];
}

- (void)show:(WDInfo *)i {
    _drive.stringValue = i.found ? (i.name ?: L(@"WD ドライブ", @"WD drive")) : L(@"ドライブ未検出", @"No drive found");
    _state.stringValue = i.found ? [NSString stringWithFormat:L(@"状態: %@%@", @"Status: %@%@"), StateText(i.state),
                                    i.via ? [NSString stringWithFormat:L(@"（%@）", @" (%@)"), i.via] : @""] : @"";
    _hint.stringValue = i.hint.length ? [L(@"パスワードのヒント: ", @"Password hint: ") stringByAppendingString:i.hint] : @"";
    _unlock.enabled = i.found && i.state == 0x01;
    if (i.found && i.state == 0x01) [_win makeFirstResponder:_pw];
}

- (void)startPolling {
    if (_poll) return;
    _poll = [NSTimer scheduledTimerWithTimeInterval:2 repeats:YES block:^(NSTimer *t) {
        if (self->_busy) return;
        if (FindCandidates().count) { [t invalidate]; self->_poll = nil; [self refresh:nil]; }
    }];
}

- (void)refresh:(id)sender {
    if (_busy) return;
    [self setBusy:YES];
    _msg.textColor = NSColor.labelColor;
    _msg.stringValue = L(@"ドライブを確認しています…", @"Checking the drive…");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        WDInfo *i = WDRun(nil);
        dispatch_async(dispatch_get_main_queue(), ^{
            [self setBusy:NO];
            [self show:i];
            if (!i.found) { self->_msg.stringValue = i.message; [self startPolling]; }
            else if (!i.ok) { self->_msg.textColor = NSColor.systemRedColor; self->_msg.stringValue = i.message; }
            else if (i.state == 0x01) self->_msg.stringValue = L(@"パスワードを入力して「ロック解除」を押してください。", @"Enter the password and click Unlock.");
            else self->_msg.stringValue = @"";
        });
    });
}

- (void)doUnlock:(id)sender {
    if (_busy || !_unlock.enabled) return;
    NSString *pw = _pw.stringValue;
    if (!pw.length) { NSBeep(); return; }
    [self setBusy:YES];
    _msg.textColor = NSColor.labelColor;
    _msg.stringValue = L(@"ロックを解除しています…", @"Unlocking…");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        WDInfo *i = WDRun(pw);
        dispatch_async(dispatch_get_main_queue(), ^{
            [self setBusy:NO];
            self->_pw.stringValue = @"";
            [self show:i];
            self->_msg.textColor = i.unlocked ? NSColor.systemGreenColor : NSColor.systemRedColor;
            self->_msg.stringValue = i.message ?: @"";
            if (!i.unlocked) [self->_win makeFirstResponder:self->_pw];
        });
    });
}
@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc > 1 && strncmp(argv[1], "--", 2) == 0 && strncmp(argv[1], "--NS", 4) != 0)
            return RunCLI(argv[1]);
        NSApplication *app = NSApplication.sharedApplication;
        app.activationPolicy = NSApplicationActivationPolicyRegular;
        AppDelegate *d = [AppDelegate new];
        app.delegate = d;
        [app run];
    }
    return 0;
}
