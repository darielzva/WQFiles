#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface WQPatchRuleItem : NSObject
@property (nonatomic, copy) NSString *ruleID;
@property (nonatomic, copy) NSString *bundleID;
@property (nonatomic, copy) NSString *relativePath;
@property (nonatomic, copy) NSString *replacementFilename;
@property (nonatomic, assign) NSUInteger byteCount;
@end

@interface WQPatchItem : NSObject
@property (nonatomic, copy) NSString *packageID;
@property (nonatomic, copy) NSString *name;
@property (nonatomic, copy) NSString *author;
@property (nonatomic, assign) NSInteger schemaVersion;
@property (nonatomic, assign) BOOL isPasswordProtected;
@property (nonatomic, assign) BOOL isPrivate;
@property (nonatomic, assign) BOOL isUnlocked;
@property (nonatomic, assign) BOOL isApplied;
@property (nonatomic, copy) NSArray<NSString *> *bundleIdentifiers;
@property (nonatomic, assign) NSInteger rulesCount;
@property (nonatomic, strong) NSURL *fileURL;
@end

@interface WQPatchManager : NSObject

+ (instancetype)sharedManager;

- (NSArray<WQPatchItem *> *)allPatches;
- (nullable WQPatchItem *)importPatchFromURL:(NSURL *)sourceURL
                                    password:(nullable NSString *)password
                                       error:(NSError * _Nullable * _Nullable)error;

- (nullable WQPatchItem *)createPatchWithName:(NSString *)name
                                       author:(NSString *)author
                                     password:(nullable NSString *)password
                                    isPrivate:(BOOL)isPrivate
                                     bundleID:(NSString *)bundleID
                                 relativePath:(NSString *)relativePath
                           replacementFileURL:(NSURL *)replacementFileURL
                                        error:(NSError * _Nullable * _Nullable)error;

- (nullable NSArray<WQPatchRuleItem *> *)unlockAndReadRulesForPackageID:(NSString *)packageID
                                                               password:(nullable NSString *)password
                                                                  error:(NSError * _Nullable * _Nullable)error;

- (BOOL)setPatchActive:(BOOL)active
             packageID:(NSString *)packageID
              password:(nullable NSString *)password
                 error:(NSError * _Nullable * _Nullable)error;

- (BOOL)deletePatchWithPackageID:(NSString *)packageID
                           error:(NSError * _Nullable * _Nullable)error;

/// Edita un parche existente (debe estar desactivado). bundleID y relativePath
/// solo se aplican a parches de una sola regla; nil o vacío los deja como están.
- (BOOL)updatePatchWithPackageID:(NSString *)packageID
                            name:(NSString *)name
                          author:(NSString *)author
                        bundleID:(nullable NSString *)bundleID
                    relativePath:(nullable NSString *)relativePath
                        password:(nullable NSString *)password
                           error:(NSError * _Nullable * _Nullable)error;

- (NSArray<NSString *> *)installedAppBundleIdentifiers;

@end

@interface WQPatchesViewController : UITableViewController
@end

FOUNDATION_EXPORT void wq_import_patch3105_url(UIViewController * _Nullable host, NSURL *url);

NS_ASSUME_NONNULL_END
