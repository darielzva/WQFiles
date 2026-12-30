#import <objc/message.h>
#import "terminus_bridge.h"

#import <Foundation/Foundation.h>
#import <fcntl.h>
#import <sys/sysctl.h>
#import <unistd.h>

#import "terminus/krw/krw.h"
#import "terminus/krw/sandbox_token.h"

// A kernel session has to be closed by the process that opened it: an
// interrupted one leaves kernel state redirected (the next session hangs
// until a reboot, and on the socket carrier closing the app first can
// restart the device). Sessions take a fraction of a second to a few
// seconds; background time keeps iOS from suspending the app in the middle
// of one when the user leaves it.
static NSUInteger gSessionTask;     // UIBackgroundTaskInvalid is 0
static void SessionTaskEnd(void) {
    id app = ((id (*)(id, SEL))objc_msgSend)(
        (id)NSClassFromString(@"UIApplication"),
        NSSelectorFromString(@"sharedApplication"));
    if (app && gSessionTask) {
        ((void (*)(id, SEL, NSUInteger))objc_msgSend)(
            app, NSSelectorFromString(@"endBackgroundTask:"), gSessionTask);
    }
    gSessionTask = 0;
}
// A kernel session that was not closed by the process that opened it (the app was killed, or suspended and then
// removed, while it worked) leaves the kernel's borrowed state as it was at that moment - a pointer can still be
// zero. The next session then hangs, or the kernel reads that pointer and the device restarts (#146: a data abort
// in the host statistics cache right after the app was opened again). A file marks an open session for this boot;
// while it is there no new session is started.
static NSString *gSessionRefusal;
static NSURL *SessionMarkerURL(void) {
    NSURL *caches = [NSFileManager.defaultManager URLsForDirectory:NSCachesDirectory
                                                        inDomains:NSUserDomainMask].firstObject;
    return [caches URLByAppendingPathComponent:@"krw-session-open"];
}
static NSString *BootSession(void) {
    char value[64] = {0}; size_t size = sizeof value - 1;
    return sysctlbyname("kern.bootsessionuuid", value, &size, NULL, 0) == 0 ? @(value) : @"";
}
static NSString *SessionFailureReason(void) { return gSessionRefusal ?: krw_last_error() ?: @""; }

static int SessionInit(krw_log_block_t logger) {
    gSessionRefusal = nil;
    NSString *boot = BootSession();
    NSString *open = [NSString stringWithContentsOfURL:SessionMarkerURL() encoding:NSUTF8StringEncoding error:nil];
    if (boot.length && [open isEqualToString:boot]) {
        gSessionRefusal = @"the last kernel session was cut off (Filza was closed or removed from memory while it "
            @"worked). Restart the device before using protected folders again.";
        return KRWStatusNotReady;
    }
    Class application = NSClassFromString(@"UIApplication");
    id app = application ? ((id (*)(id, SEL))objc_msgSend)(
        (id)application, NSSelectorFromString(@"sharedApplication")) : nil;
    if (app && !gSessionTask) {
        gSessionTask = ((NSUInteger (*)(id, SEL, id, id))objc_msgSend)(
            app, NSSelectorFromString(
                @"beginBackgroundTaskWithName:expirationHandler:"),
            @"kernel session", nil);
    }
    // The mark is set when the engine has the kernel's addresses and turns to the kernel itself. Finding them
    // writes nothing there, and that is the part the system ends an app in when memory is short.
    krw_log_block_t marking = ^(NSString *line) {
        if (boot.length && [line hasPrefix:@"KRW target derived"])
            [boot writeToURL:SessionMarkerURL() atomically:YES encoding:NSUTF8StringEncoding error:nil];
        if (logger) logger(line);
    };
    int status = krw_init(marking);
    if (status != KRWStatusOK) {
        // A refused start has closed what it opened. One that failed half-way keeps the mark.
        if (!krw_is_ready()) [NSFileManager.defaultManager removeItemAtURL:SessionMarkerURL() error:nil];
        SessionTaskEnd();
    }
    return status;
}
static int SessionDeinit(void) {
    int closed = krw_deinit();
    if (closed == KRWStatusOK) [NSFileManager.defaultManager removeItemAtURL:SessionMarkerURL() error:nil];
    SessionTaskEnd();
    return closed;
}

extern int64_t sandbox_extension_consume(const char *token);

static NSString *SysctlString(const char *name) {
    char value[128] = {0};
    size_t size = sizeof value - 1;
    if (sysctlbyname(name, value, &size, NULL, 0) != 0) return nil;
    return @(value);
}

static NSURL *StateURL(NSString *name) {
    NSURL *documents = [NSFileManager.defaultManager
        URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask]
        .firstObject;
    return [documents URLByAppendingPathComponent:name];
}

// Tokens are keyed to the boot they were issued in.
static NSString *BootIdentity(void) {
    NSString *session = SysctlString("kern.bootsessionuuid");
    if (session.length) return session;
    struct timeval boot = {0};
    size_t size = sizeof boot;
    if (sysctlbyname("kern.boottime", &boot, &size, NULL, 0) != 0) return nil;
    return [NSString stringWithFormat:@"boot-%ld", (long)boot.tv_sec];
}

// One-line outcome in Documents/terminus_status.txt, readable from Filza
// itself when no console is attached.
static NSString *gLastStatus;

const char *terminus_last_status(void) {
    @synchronized ([NSFileManager class]) {
        return gLastStatus.UTF8String;
    }
}

// What the engine logged, for the alert's Copy button: the start of the run
// (patchfinder result, profile, carrier setup) and its last lines. The part
// in between is mostly per-write progress.
static NSMutableArray<NSString *> *gLogHead;
static NSMutableArray<NSString *> *gLogTail;
static NSUInteger gLogDropped;
static const NSUInteger kLogHeadLines = 150;
static const NSUInteger kLogTailLines = 80;

static void NoteLogLine(NSString *line) {
    @synchronized ([NSFileManager class]) {
        if (!gLogHead) gLogHead = [NSMutableArray array];
        if (!gLogTail) gLogTail = [NSMutableArray array];
        if (gLogHead.count < kLogHeadLines) {
            [gLogHead addObject:line ?: @""];
            return;
        }
        [gLogTail addObject:line ?: @""];
        if (gLogTail.count > kLogTailLines) {
            [gLogTail removeObjectAtIndex:0];
            ++gLogDropped;
        }
    }
}

const char *terminus_log_tail(void) {
    static NSString *joined;
    @synchronized ([NSFileManager class]) {
        NSMutableArray<NSString *> *lines = [NSMutableArray array];
        [lines addObjectsFromArray:gLogHead ?: @[]];
        if (gLogDropped) {
            [lines addObject:[NSString stringWithFormat:
                @"... %lu line(s) left out ...", (unsigned long)gLogDropped]];
        }
        [lines addObjectsFromArray:gLogTail ?: @[]];
        joined = [lines componentsJoinedByString:@"\n"];
        return joined.UTF8String;
    }
}

const char *terminus_last_log_line(void) {
    static NSString *last;
    @synchronized ([NSFileManager class]) {
        last = gLogTail.lastObject ?: gLogHead.lastObject ?: @"";
        return last.UTF8String;
    }
}

static void RecordStatus(NSString *status) {
    NSLog(@"[Terminus] %@", status);
    @synchronized ([NSFileManager class]) {
        gLastStatus = [NSString stringWithFormat:@"%@ %@: %@",
            SysctlString("hw.machine") ?: @"?",
            SysctlString("kern.osversion") ?: @"?", status];
    }
    NSString *line = [NSString stringWithFormat:@"%@ %@ %@ %@\n", [NSDate date],
        SysctlString("hw.machine") ?: @"?", SysctlString("kern.osversion") ?: @"?",
        status];
    [line writeToURL:StateURL(@"terminus_status.txt") atomically:YES
            encoding:NSUTF8StringEncoding error:nil];
}

static BOOL CanWriteOutsideContainer(void) {
    int fd = open("/var/mobile/.sbx_check", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return NO;
    close(fd);
    unlink("/var/mobile/.sbx_check");
    return YES;
}

static BOOL ConsumeTokens(NSDictionary<NSString *, NSString *> *tokens) {
    BOOL any = NO;
    for (NSString *path in tokens) {
        int64_t handle = sandbox_extension_consume(tokens[path].UTF8String);
        NSLog(@"[Terminus] consume %@ -> handle %lld", path, handle);
        any = any || handle >= 0;
    }
    return any && CanWriteOutsideContainer();
}

bool terminus_os_supported(void) {
    NSString *build = SysctlString("kern.osversion");
    return [build hasPrefix:@"24A"] || [build hasPrefix:@"24B"];
}

bool terminus_consume_cached_tokens(void) {
    NSDictionary *cache =
        [NSDictionary dictionaryWithContentsOfURL:StateURL(@".terminus_tokens")];
    NSString *boot = BootIdentity();
    NSDictionary *tokens = cache[@"tokens"];
    if (!boot.length || ![cache[@"boot"] isEqual:boot] ||
        ![tokens isKindOfClass:NSDictionary.class] || !tokens.count) {
        return false;
    }
    BOOL escaped = ConsumeTokens(tokens);
    if (escaped) RecordStatus(@"OK: cached sandbox tokens consumed");
    else NSLog(@"[Terminus] cached tokens rejected");
    return escaped;
}

// A run that takes the device down never reaches the cleanup below, so its
// marker survives into the next boot. Two such runs in a row turn the exploit
// off until the user deletes Documents/.terminus_attempts. A marker left in
// the same boot only means the app was closed or killed while it was working
// (the KASLR step alone can take a minute); that is harmless and never locks.
static const NSInteger kMaximumPanics = 2;

// Right after a boot the system is still starting daemons and paging; the
// kernel-stack groom and the ANE loads are unreliable until that settles.
static const double kBootCooldownSeconds = 90;
static const double kRetryCooldownSeconds = 45;

static double SecondsSinceBoot(void) {
    struct timeval boot = {0};
    size_t size = sizeof boot;
    if (sysctlbyname("kern.boottime", &boot, &size, NULL, 0) != 0 ||
        boot.tv_sec <= 0) return 1e9;
    return [NSDate date].timeIntervalSince1970 - (double)boot.tv_sec;
}

static NSString *const kRebootHint =
    @"\nThis failed more than once. Reboot the device, wait about two "
    @"minutes after unlocking, then open the app again.";

// Consecutive failed runs of this build; a success clears it.
static NSInteger NoteFailure(BOOL failed) {
    NSURL *url = StateURL(@".terminus_failures");
    if (!failed) {
        [NSFileManager.defaultManager removeItemAtURL:url error:nil];
        return 0;
    }
    NSInteger count = [[NSString stringWithContentsOfURL:url
        encoding:NSUTF8StringEncoding error:nil] integerValue] + 1;
    [[NSString stringWithFormat:@"%ld\n", (long)count] writeToURL:url
        atomically:YES encoding:NSUTF8StringEncoding error:nil];
    return count;
}

static NSLock *KernelLock(void) {
    static NSLock *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ lock = [NSLock new]; });
    return lock;
}

static int SandboxEscapeLocked(void);
int terminus_set_owner(NSArray<NSString *> *paths, uid_t owner, gid_t group);

int terminus_sandbox_escape(void) {
    [KernelLock() lock];
    int result = SandboxEscapeLocked();
    [KernelLock() unlock];
    return result;
}

static int SandboxEscapeLocked(void) {
    @autoreleasepool {
        // "<panics> <build stamp> <boot>": a new build of the tweak starts
        // from zero, so an update is never locked out by an older build.
        NSURL *attemptsURL = StateURL(@".terminus_attempts");
        NSString *stamp = @(__DATE__ "_" __TIME__);
        stamp = [stamp stringByReplacingOccurrencesOfString:@" " withString:@"_"];
        NSArray<NSString *> *saved = [[[NSString
            stringWithContentsOfURL:attemptsURL encoding:NSUTF8StringEncoding
                              error:nil] stringByTrimmingCharactersInSet:
                NSCharacterSet.whitespaceAndNewlineCharacterSet]
            componentsSeparatedByString:@" "];
        NSString *bootTag = [BootIdentity() ?: @"-"
            stringByReplacingOccurrencesOfString:@" " withString:@"_"];
        NSInteger panics = 0;
        if (saved.count == 3 && [saved[1] isEqual:stamp]) {
            panics = saved[0].integerValue +
                ([saved[2] isEqual:bootTag] ? 0 : 1);
        }
        if (panics >= kMaximumPanics) {
            RecordStatus([NSString stringWithFormat:
                @"disabled: the device restarted during the exploit %ld times "
                @"in a row. Delete Documents/.terminus_attempts to try again.",
                (long)panics]);
            return -10;
        }
        void (^arm)(BOOL) = ^(BOOL armed) {
            if (armed) {
                [[NSString stringWithFormat:@"%ld %@ %@\n", (long)panics,
                    stamp, bootTag] writeToURL:attemptsURL atomically:YES
                             encoding:NSUTF8StringEncoding error:nil];
            } else {
                [NSFileManager.defaultManager removeItemAtURL:attemptsURL
                                                        error:nil];
            }
        };
        // A run that was cut short (app closed or killed) leaves gigabytes
        // of just-freed memory behind, and the kernel-stack groom of the next
        // run then often finds no memory pressure to work with. On the
        // iPad M5, relaunches within 20 s of a killed run mostly found no
        // kernel stack at all; runs spaced a minute apart mostly passed.
        NSDate *lastStart = [[NSFileManager.defaultManager
            attributesOfItemAtPath:attemptsURL.path error:nil]
            fileModificationDate];
        double sinceLast = lastStart ? -lastStart.timeIntervalSinceNow : 1e9;
        if (sinceLast >= 0 && sinceLast < kRetryCooldownSeconds) {
            NSLog(@"[Terminus] previous run started %.0f s ago and did not "
                  @"finish; waiting %.0f s", sinceLast,
                  kRetryCooldownSeconds - sinceLast);
            usleep((useconds_t)((kRetryCooldownSeconds - sinceLast) * 1e6));
        }
        double sinceBoot = SecondsSinceBoot();
        if (sinceBoot < kBootCooldownSeconds) {
            NSLog(@"[Terminus] %.0f s since boot; waiting %.0f s for the "
                  @"system to settle", sinceBoot,
                  kBootCooldownSeconds - sinceBoot);
            usleep((useconds_t)((kBootCooldownSeconds - sinceBoot) * 1e6));
        }
        arm(YES);

        // Closing the app during the kernelcache download is not a crash:
        // the counter is off for exactly that phase.
        // FilzaTest: ademas de NSLog, guardar el log en Documents para verlo en la app.
        [NSFileManager.defaultManager removeItemAtURL:StateURL(@"terminus_log.txt") error:nil];
        krw_log_block_t logger = ^(NSString *line) {
            NSLog(@"[Terminus] %@", line);
            NoteLogLine(line);
            NSURL *logURL = StateURL(@"terminus_log.txt");
            FILE *f = fopen(logURL.fileSystemRepresentation, "a");
            if (f) {
                fprintf(f, "%s\n", line.UTF8String);
                fclose(f);
            }
            if ([line containsString:@"KASLR downloading exact"]) {
                arm(NO);
            } else if ([line containsString:@"KASLR kernelcache downloaded"] ||
                       [line containsString:@"KASLR kernelcache download failed"]) {
                arm(YES);
            }
        };
        int status = SessionInit(logger);
        if (status != KRWStatusOK) {
            NSString *build = SysctlString("kern.osversion") ?: @"";
            unichar last = build.length ?
                [build characterAtIndex:build.length - 1] : 0;
            // Beta builds end in a lowercase letter; their ANE driver is laid
            // out differently and has no carrier.
            NSString *hint = (last >= 'a' && last <= 'z') ?
                @"\nThis is a beta build. Only the 27.0-27.2.1 releases are "
                @"supported." : @"";
            // A reboot does not help a build without support or a download
            // that fails.
            NSString *reason = SessionFailureReason();
            BOOL retryable = !gSessionRefusal && !hint.length && ![reason hasPrefix:@"KPF:"] &&
                ![reason containsString:@"kernelcache"];
            if (NoteFailure(retryable) >= 2) hint = kRebootHint;
            RecordStatus([NSString stringWithFormat:
                @"krw_init failed (%d): %@%@", status, reason, hint]);
            // A clean refusal (unsupported geometry, no network for the
            // kernelcache, ...) is not a crash.
            [NSFileManager.defaultManager removeItemAtURL:attemptsURL error:nil];
            return -1;
        }

        NSString *failure = nil;
        NSDictionary<NSString *, NSString *> *tokens = krw_sandbox_issue_tokens(
            @[@"/", @"/private/var"], logger, &failure);
        int closed = SessionDeinit();
        NSLog(@"[Terminus] krw_deinit=%d", closed);
        [NSFileManager.defaultManager removeItemAtURL:attemptsURL error:nil];
        if (!tokens.count) {
            RecordStatus([NSString stringWithFormat:@"no sandbox tokens: %@%@",
                failure ?: @"unknown",
                NoteFailure(YES) >= 2 ? kRebootHint : @""]);
            return -2;
        }

        NSString *boot = BootIdentity();
        if (boot.length) {
            [@{@"boot": boot, @"tokens": tokens}
                writeToURL:StateURL(@".terminus_tokens") atomically:YES];
        }
        BOOL escaped = ConsumeTokens(tokens);
        NoteFailure(!escaped);
        RecordStatus(escaped ? @"OK: sandbox tokens consumed" :
            @"tokens issued but the sandbox is still closed");
        return escaped ? 0 : -3;
    }
}

// Ownership changes write to kernel heap objects. The marker holds the boot
// it was written in and how many sessions in a row were cut short by a
// restart. One such restart is forgiven (the app may simply have been killed
// before an ordinary reboot); after two in a row the feature stays off until
// Documents/.terminus_own_attempt is deleted.
int terminus_take_ownership(NSArray<NSString *> *paths) {
    return terminus_set_owner(paths, getuid(), (gid_t)-1);
}

static NSString *gOwnershipError;

const char *terminus_ownership_error(void) {
    static char text[1024];
    @synchronized ([NSFileManager class]) {
        strlcpy(text, (gOwnershipError ?: @"").UTF8String ?: "", sizeof text);
    }
    return text;
}

static void SetOwnershipError(NSString *text) {
    @synchronized ([NSFileManager class]) { gOwnershipError = [text copy]; }
}

// One kernel session; `next` hands out batches until it returns nil. A batch
// may depend on the previous one (a directory has to be ours before what is
// inside it can be examined).
static int OwnershipSession(uid_t owner, gid_t group,
                            NSArray<NSString *> *(^next)(void)) {
    if (!terminus_os_supported()) return 0;
    [KernelLock() lock];
    int result = -1;
    @autoreleasepool {
        NSArray<NSString *> *paths = next();
        if (!paths.count) {
            [KernelLock() unlock];
            return 0;
        }
        NSURL *markerURL = StateURL(@".terminus_own_attempt");
        NSString *bootTag = BootIdentity() ?: @"-";
        NSString *saved = [[NSString stringWithContentsOfURL:markerURL
            encoding:NSUTF8StringEncoding error:nil]
            stringByTrimmingCharactersInSet:
                NSCharacterSet.whitespaceAndNewlineCharacterSet];
        NSArray<NSString *> *fields = saved.length
            ? [saved componentsSeparatedByString:@" "] : @[];
        NSInteger strikes = 0;
        if (fields.count) {
            strikes = fields.count > 1 ? MAX(fields[1].integerValue, 1) : 1;
            if ([fields[0] isEqualToString:bootTag]) {
                // Left by this boot: the process died, the device did not.
                strikes -= 1;
            } else if (strikes >= 2) {
                SetOwnershipError(@"ownership changes are off: the device "
                    @"restarted during one twice in a row. Delete "
                    @"Documents/.terminus_own_attempt to turn them back on.");
                NSLog(@"[Terminus] %@", gOwnershipError);
                [KernelLock() unlock];
                return -1;
            } else {
                NSLog(@"[Terminus] ownership: an earlier session ended in a "
                      @"restart; trying once more");
            }
        }
        [[NSString stringWithFormat:@"%@ %ld", bootTag, (long)(strikes + 1)]
            writeToURL:markerURL atomically:YES
              encoding:NSUTF8StringEncoding error:nil];
        krw_log_block_t logger = ^(NSString *line) {
            NSLog(@"[Terminus] %@", line);
            NoteLogLine(line);
        };
        int status = SessionInit(logger);
        if (status == KRWStatusOK) {
            NSMutableArray<NSString *> *all = [NSMutableArray array];
            NSString *failure = nil;
            while (paths.count && !failure) {
                [all addObjectsFromArray:krw_apfs_take_ownership(
                    paths, owner, group, logger, &failure)];
                if (!failure) paths = next();
            }
            int closed = SessionDeinit();
            NSLog(@"[Terminus] ownership: %lu changed, krw_deinit=%d%@",
                  (unsigned long)all.count, closed,
                  failure ? [@", " stringByAppendingString:failure] : @"");
            if (all.count && owner == getuid()) {
                // Record of what was changed, so it can be put back by hand.
                NSURL *journalURL = StateURL(@"terminus_owned.txt");
                NSMutableString *journal = [([NSString
                    stringWithContentsOfURL:journalURL
                    encoding:NSUTF8StringEncoding error:nil] ?: @"")
                    mutableCopy];
                for (NSString *path in all) {
                    [journal appendFormat:@"%@ %@\n", NSDate.date, path];
                }
                [journal writeToURL:journalURL atomically:YES
                           encoding:NSUTF8StringEncoding error:nil];
            }
            if (failure) SetOwnershipError(failure);
            result = failure && !all.count ? -1 : (int)all.count;
        } else {
            SetOwnershipError([NSString stringWithFormat:
                @"krw_init failed (%d): %@", status, SessionFailureReason()]);
            NSLog(@"[Terminus] ownership: %@", gOwnershipError);
        }
        [NSFileManager.defaultManager removeItemAtURL:markerURL error:nil];
    }
    [KernelLock() unlock];
    return result;
}

int terminus_set_owner(NSArray<NSString *> *paths, uid_t owner, gid_t group) {
    __block NSArray<NSString *> *pending = paths;
    return OwnershipSession(owner, group, ^NSArray<NSString *> *{
        NSArray<NSString *> *batch = pending;
        pending = nil;
        return batch;
    });
}

int terminus_take_ownership_stepwise(NSString *(^next)(void)) {
    return OwnershipSession(getuid(), (gid_t)-1, ^NSArray<NSString *> *{
        NSString *path = next();
        return path ? @[path] : nil;
    });
}

int terminus_bundle_window_is_open(void) {
    return krw_bundle_window_is_open();
}

int terminus_bundle_window(int open) {
    if (!terminus_os_supported()) return -1;
    [KernelLock() lock];
    int result = -1;
    @autoreleasepool {
        // "<boot> <name pointer>", written before the first kernel write and
        // removed once the name is back.
        NSURL *stateURL = StateURL(@".terminus_bundle_window");
        NSString *bootTag = BootIdentity() ?: @"-";
        uint64_t saved = 0;
        NSArray<NSString *> *parts = [[[NSString
            stringWithContentsOfURL:stateURL encoding:NSUTF8StringEncoding
            error:nil] stringByTrimmingCharactersInSet:
                NSCharacterSet.whitespaceAndNewlineCharacterSet]
            componentsSeparatedByString:@" "];
        if (parts.count == 2 && [parts[0] isEqualToString:bootTag]) {
            saved = strtoull(parts[1].UTF8String, NULL, 16);
        }
        krw_log_block_t logger = ^(NSString *line) {
            NSLog(@"[Terminus] %@", line);
            NoteLogLine(line);
        };
        int status = SessionInit(logger);
        if (status == KRWStatusOK) {
            NSString *failure = nil;
            result = krw_bundle_window(open != 0, saved, ^(uint64_t original) {
                [[NSString stringWithFormat:@"%@ %llx", bootTag, original]
                    writeToURL:stateURL atomically:YES
                      encoding:NSUTF8StringEncoding error:nil];
            }, logger, &failure);
            int closed = SessionDeinit();
            NSLog(@"[Terminus] bundle window %d: %d, krw_deinit=%d %@", open,
                  result, closed, failure ?: @"");
            if (failure) SetOwnershipError(failure);
            if (!krw_bundle_window_is_open()) {
                [NSFileManager.defaultManager removeItemAtURL:stateURL
                                                        error:nil];
            }
        } else {
            SetOwnershipError([NSString stringWithFormat:
                @"krw_init failed (%d): %@", status, SessionFailureReason()]);
            NSLog(@"[Terminus] bundle window: %@", gOwnershipError);
        }
    }
    [KernelLock() unlock];
    return result;
}
