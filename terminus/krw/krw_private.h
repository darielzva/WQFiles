#import "krw.h"

NS_ASSUME_NONNULL_BEGIN

// Demo-only carrier controls. Bulk begin and end must remain paired. On a
// socket target, the pair temporarily uses the acknowledged ANE cache and
// restores the socket before it returns to normal buffer reads and writes.
FOUNDATION_EXPORT int krw_kread_bulk_session_begin(void);
FOUNDATION_EXPORT int krw_kread_bulk_session_end(void);
FOUNDATION_EXPORT int krw_kwrite64_observed(uint64_t kaddr, uint64_t value);
FOUNDATION_EXPORT int krw_kmax64(uint64_t kaddr, uint64_t value);
FOUNDATION_EXPORT int krw_kwrite64_exact(uint64_t kaddr, uint64_t value);
FOUNDATION_EXPORT int krw_transport_quiesce(uint32_t timeout_ms);

NS_ASSUME_NONNULL_END
