#ifndef terminus_bridge_h
#define terminus_bridge_h

#include <stdbool.h>

// iOS 27.0 - 27.2.1 path: Terminus (ANE kernel read/write, kernel
// patchfinder) instead of the Darksword exploit.

// True on builds 24Axxx / 24Bxxx (27.0 through 27.2.1). 27.3 fixed both the
// ANE parser bug and the KASLR disclosure.
bool terminus_os_supported(void);

// Consume the sandbox tokens cached by an earlier run in this boot. Returns
// true when the process can now write outside its container. Cheap: no
// kernel work at all.
bool terminus_consume_cached_tokens(void);

// Full run: kernel read/write, read-write sandbox extension tokens for "/"
// and the data volume, consume them, cache them for the rest of the boot.
// Returns 0 on success.
//
// The process credential is not changed on this path (it is in read-only
// kernel memory). Items of other users are handled one at a time with
// terminus_take_ownership().
int terminus_sandbox_escape(void);

// Last outcome recorded by this process (device, build and reason), or NULL
// when nothing has run yet. Used to tell the user why a run failed.
const char *terminus_last_status(void);

// The last 80 lines the engine logged in this process, newline-separated.
// Copied to the pasteboard with the failure text so a report carries them.
const char *terminus_log_tail(void);

#ifdef __OBJC__
#import <Foundation/Foundation.h>
// Makes the current user the owner of each path (files or directories on the
// data volume) so ordinary Unix permissions let the app modify them. Runs a
// short kernel session. Returns how many paths changed owner, -1 when the
// kernel session failed or the feature is off.
int terminus_take_ownership(NSArray<NSString *> *paths);
// Same mechanism with an explicit owner and group ((gid_t)-1 keeps the
// group); used to hand an item back.
int terminus_set_owner(NSArray<NSString *> *paths, uid_t owner, gid_t group);

// Same, one path at a time inside a single kernel session: `next` is asked
// for the next path after the previous one has been handled, until it
// returns nil.
int terminus_take_ownership_stepwise(NSString *(^next)(void));

// App bundles are write-protected by the sandbox whoever owns the files.
// Opens (1) or closes (0) the window during which they can be modified;
// returns 1 on success, -1 on failure. Closing also repairs a window an
// earlier run left open.
int terminus_bundle_window(int open);
int terminus_bundle_window_is_open(void);

// Why the last ownership change failed in the kernel engine; empty if none.
const char *terminus_ownership_error(void);
#endif

// The engine's most recent log line ("" before the first one).
const char *terminus_last_log_line(void);

#endif
