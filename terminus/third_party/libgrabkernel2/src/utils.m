#import "utils.h"
#import <Foundation/Foundation.h>
#import <sys/sysctl.h>
#if !(TARGET_OS_MACCATALYST || TARGET_OS_OSX)
#import <UIKit/UIKit.h>
#endif

NSString *fetchSysctlString(const char *name) {
    char buffer[256];
    size_t size = sizeof(buffer);
    if (sysctlbyname(name, buffer, &size, NULL, 0) != 0) {
        return nil;
    }
    return [NSString stringWithCString:buffer encoding:NSUTF8StringEncoding];
}

NSString *getOsStr(void) {
#if TARGET_OS_MACCATALYST || TARGET_OS_OSX
    return @"macOS";
#else
    if (NSProcessInfo.processInfo.iOSAppOnMac) {
        return @"macOS";
    } else {
        switch (UIDevice.currentDevice.userInterfaceIdiom) {
            case UIUserInterfaceIdiomPad:
                if (@available(iOS 13.0, *)) {
                    return @"iPadOS";
                }
            case UIUserInterfaceIdiomPhone:
                return @"iOS";
            case UIUserInterfaceIdiomTV:
                return @"tvOS";
            case UIUserInterfaceIdiomMac:
                return @"macOS";
            default:
                ERRLOG("Unrecognized device type %d!\n", (int)UIDevice.currentDevice.userInterfaceIdiom);
                return nil;
        }
    }
#endif

    ERRLOG("Unsupported platform!\n");
    return nil;
}

NSString* getBuild(void) {
    NSString* build = fetchSysctlString("kern.osversion");
    if (!build) {
        ERRLOG("Failed to get build!\n");
        return nil;
    }

    return build;
}

NSString* getModelIdentifier(void) {
    NSString* modelIdentifier = fetchSysctlString("hw.product");
    if (!modelIdentifier) {
        ERRLOG("Failed to get model identifier!\n");
        return nil;
    }

    return modelIdentifier;
}

NSString *getBoardconfig(void) {
    NSString *boardconfig = fetchSysctlString("hw.target");
    if (!boardconfig) {
        ERRLOG("Failed to get boardconfig!\n");
        return nil;
    }

    return boardconfig;
}


static NSString *gLastError;

void grabkernel_record_error(const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    NSString *message = [[NSString alloc] initWithFormat:@(format)
                                               arguments:arguments];
    va_end(arguments);
    message = [message stringByTrimmingCharactersInSet:
        NSCharacterSet.whitespaceAndNewlineCharacterSet];
    @synchronized([NSProcessInfo class]) {
        // Keep the first, most specific failure of a chain.
        if (!gLastError.length) gLastError = message;
    }
}

NSString *grabkernel_last_error(void) {
    @synchronized([NSProcessInfo class]) {
        return gLastError ?: @"";
    }
}

void grabkernel_clear_error(void) {
    @synchronized([NSProcessInfo class]) {
        gLastError = nil;
    }
}
