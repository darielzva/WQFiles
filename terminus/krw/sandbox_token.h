#import <Foundation/Foundation.h>

#import "krw_ext.h"

NS_ASSUME_NONNULL_BEGIN

/// Issues read-write sandbox extension tokens for `paths` on top of an
/// initialized Terminus session (krw_init must have returned KRWStatusOK).
///
/// The process first consumes an ordinary read-write extension for its own
/// container. That extension's kernel record is then located through
/// allproc -> proc -> proc_ro -> ucred -> label -> sandbox -> extension set
/// and its path length is cleared, which makes it a prefix of every path.
/// While it is in that state the sandbox lets the process issue read-write
/// extensions for the requested paths. Only the zero carrier is used on the
/// record (the unsigned-max carrier is not safe on small MTE-tagged heap
/// objects); the record is discarded afterwards by releasing its handle.
///
/// Returns path -> token; pass a token to sandbox_extension_consume() in any
/// process of the same user to gain read-write file access below that path
/// (Unix permissions still apply). Returns nil and sets `failure` on error.
FOUNDATION_EXPORT NSDictionary<NSString *, NSString *> *_Nullable
krw_sandbox_issue_tokens(NSArray<NSString *> *paths,
                         krw_log_block_t _Nullable logger,
                         NSString *_Nullable *_Nullable failure);

/// Makes `owner` the owner of each path by rewriting the uid in the file's
/// in-memory APFS inode. With `group` (gid_t)-1 the group is kept, except
/// group 0, which follows the owner; any other value is set as given. Needs an initialized session. Paths on a read-only volume, symlinks
/// and paths already owned by `owner` are skipped. Returns the paths now owned
/// by `owner`; `failure` is set when the batch stopped early.
FOUNDATION_EXPORT NSArray<NSString *> *krw_apfs_take_ownership(
    NSArray<NSString *> *paths, uid_t owner, gid_t group,
    krw_log_block_t _Nullable logger,
    NSString *_Nullable *_Nullable failure);

/// Opens or closes the app-bundle write window (see the implementation).
/// `savedOriginal` is the name pointer recorded by an earlier run that left
/// the window open, or 0. `willOpen` runs before the first kernel write.
/// 1 = done, -1 = failed.
FOUNDATION_EXPORT int krw_bundle_window(BOOL open, uint64_t savedOriginal,
    void (^_Nullable willOpen)(uint64_t original),
    krw_log_block_t _Nullable logger, NSString *_Nullable *_Nullable failure);
/// YES when the kernel currently reports the stand-in path. No kernel access.
FOUNDATION_EXPORT BOOL krw_bundle_window_is_open(void);

NS_ASSUME_NONNULL_END
