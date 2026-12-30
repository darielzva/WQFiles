// krw_ext.h - additions on top of the upstream Terminus engine. Everything
// that is not upstream's lives here (and in ../kpf, sandbox_token.*), so a
// new upstream drop replaces the other files as they are. The three places
// where upstream code calls into this file are marked "[ext]".
#import <Foundation/Foundation.h>

#import "krw.h"
#import "krw_private.h"

NS_ASSUME_NONNULL_BEGIN

/// Unslid process/sandbox layout derived by the kernel patchfinder (../kpf)
/// from the running build's kernelcache. Add KRWInfo.kernelSlide to `allproc`.
typedef struct {
    uint64_t allproc;
    uint32_t procPidOffset;
    uint32_t procROOffset;
    uint32_t procROCredOffset;
    uint32_t credLabelOffset;
    uint32_t labelSandboxOffset;
} KRWProcessLayout;
/// Needs a successful krw_init (the kernelcache is on disk by then). NO when
/// the patchfinder did not find the layout; krw_ext_last_error() says why.
FOUNDATION_EXPORT BOOL krw_process_layout(KRWProcessLayout *layout);
FOUNDATION_EXPORT NSString *krw_ext_last_error(void);

/// Sets exactly eight bytes to zero. On the ANE carrier this is the zero
/// model alone, which touches nothing but the target (the unsigned-max model
/// also reads 0x40 past its target).
FOUNDATION_EXPORT int krw_kzero64(uint64_t kaddr);

/// YES when the session runs on the socket carrier (ANE stopped; buffer
/// reads and writes are direct eight-byte copies).
FOUNDATION_EXPORT BOOL krw_ext_socket_carrier(void);
/// YES when a bulk read session makes reads faster (the ANE carrier).
FOUNDATION_EXPORT BOOL krw_ext_bulk_useful(void);
/// YES when an exact eight-byte write shows other threads only the old
/// value, zero, or the new value: the socket carrier (one copy) and the
/// two-map zero model. The one-map H12 zero model leaves parser residue in
/// the target until the max store lands, and the direct exact writer has not
/// been examined.
FOUNDATION_EXPORT BOOL krw_ext_clean_exact_write(void);

// Called by the engine.
@class KRWContext;
/// Waits out the window in which a returned model load may not have stored
/// yet. `milliseconds` is upstream's fixed bound; once this device's stores
/// were measured (KRWExtCalibrateStores) the wait is zero for stores that are
/// visible on return, else three times the worst measurement plus 20 ms.
void KRWExtSettleAsyncStores(unsigned milliseconds);
void KRWExtCalibrateStores(KRWContext *context, int flavor, unsigned count,
                           uint64_t dataAddress, NSData *frozen);
int64_t KRWExtUnloadDelayNS(int64_t fallback);
NSData *_Nullable KRWExtEmbeddedTemplate(NSString *name);
NSString *_Nullable KRWExtKernelBuild(NSString *_Nullable build);

NS_ASSUME_NONNULL_END
