#import "krw_api_internal.h"
#import "krw_private.h"

#pragma mark - Bundled demo operations

int krw_kread_bulk_session_begin(void) {
    NSRecursiveLock *lock = KRWAPILock();
    [lock lock];
    @try {
        KRWContext *context = KRWAPIContext();
        if (!context.primitiveActive) {
            return KRWAPISetError(KRWStatusNotReady,
                @"bulk session requested before KRW initialization");
        }
        NSError *error = nil;
        if (![context beginBulkReadSessionWithError:&error]) {
            return KRWAPISetError(KRWStatusPrimitiveFailed,
                error.localizedDescription ?: @"bulk session begin failed");
        }
        KRWAPIClearError();
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kread_bulk_session_end(void) {
    NSRecursiveLock *lock = KRWAPILock();
    [lock lock];
    @try {
        KRWContext *context = KRWAPIContext();
        if (!context) {
            return KRWAPISetError(KRWStatusNotReady,
                @"bulk cleanup requested without a context");
        }
        NSError *error = nil;
        BOOL ended = [context endBulkReadSessionWithError:&error];
        if (!ended) {
            return KRWAPISetError(KRWStatusPrimitiveFailed,
                error.localizedDescription ?: @"bulk session cleanup failed");
        }
        KRWAPIClearError();
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kmax64(uint64_t address, uint64_t value) {
    NSRecursiveLock *lock = KRWAPILock();
    [lock lock];
    @try {
        KRWContext *context = KRWAPIContext();
        if (!context.primitiveActive) {
            return KRWAPISetError(KRWStatusNotReady, @"kmax64 before krw_init");
        }
        if ([context isStableSocketCarrierActive] &&
            !context.isBulkReadSessionActive) {
            return KRWAPISetError(KRWStatusInvalidArgument,
                @"atomic kmax64 requires an open Demo bulk session");
        }
        NSError *error = nil;
        if (![context write64MaxAtAddress:address value:value
                                loadResult:NULL error:&error]) {
            return KRWAPISetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:@"kmax64 %@ failed: %@",
                    KRWHex64(address),
                    error.localizedDescription ?: context.lastError]);
        }
        KRWAPIClearError();
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kwrite64_exact(uint64_t address, uint64_t value) {
    NSRecursiveLock *lock = KRWAPILock();
    [lock lock];
    @try {
        KRWContext *context = KRWAPIContext();
        if (!context.primitiveActive) {
            return KRWAPISetError(KRWStatusNotReady,
                                  @"kwrite64_exact before krw_init");
        }
        if ([context isStableSocketCarrierActive]) {
            return krw_kwritebuf(address, &value, sizeof(value));
        }
        NSError *error = nil;
        if (![context write64ExactAtAddress:address value:value error:&error]) {
            return KRWAPISetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:@"kwrite64_exact %@ failed: %@",
                    KRWHex64(address),
                    error.localizedDescription ?: context.lastError]);
        }
        KRWAPIClearError();
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_transport_quiesce(uint32_t timeout_ms) {
    NSRecursiveLock *lock = KRWAPILock();
    [lock lock];
    @try {
        KRWContext *context = KRWAPIContext();
        if (!context) {
            return KRWAPISetError(KRWStatusNotReady,
                @"transport quiesce requested without a context");
        }
        NSError *error = nil;
        NSTimeInterval timeout = (NSTimeInterval)timeout_ms / 1000.0;
        if (![context quiesceTransportWithTimeout:timeout error:&error]) {
            return KRWAPISetError(KRWStatusPrimitiveFailed,
                error.localizedDescription ?: @"ANE unload drain failed");
        }
        KRWAPIClearError();
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}

int krw_kwrite64_observed(uint64_t address, uint64_t value) {
    NSRecursiveLock *lock = KRWAPILock();
    [lock lock];
    @try {
        KRWContext *context = KRWAPIContext();
        int status = KRWAPIValidateBuffer(address, &value, sizeof(value),
                                          @"kwrite64_observed");
        if (status != KRWStatusOK) return status;
        if ((address & 7) != 0) {
            return KRWAPISetError(KRWStatusInvalidArgument,
                @"kwrite64_observed requires an aligned 8-byte address");
        }
        if (!context.isBulkReadSessionActive) {
            return KRWAPISetError(KRWStatusNotReady,
                @"kwrite64_observed requires an open bulk session");
        }
        NSError *error = nil;
        if (![context observedWrite64AtAddress:address value:value
                                          error:&error]) {
            return KRWAPISetError(KRWStatusPrimitiveFailed,
                [NSString stringWithFormat:
                    @"kwrite64_observed %@ failed: %@", KRWHex64(address),
                    error.localizedDescription ?: context.lastError]);
        }
        KRWAPIClearError();
        return KRWStatusOK;
    } @finally {
        [lock unlock];
    }
}
