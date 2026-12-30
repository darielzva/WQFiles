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

/// Como el anterior, y además reemplaza el archivo de las reglas indicadas
/// (clave: id de la regla; valor: URL del archivo nuevo). Vale para parches
/// de una o varias reglas.
- (BOOL)updatePatchWithPackageID:(NSString *)packageID
                            name:(NSString *)name
                          author:(NSString *)author
                        bundleID:(nullable NSString *)bundleID
                    relativePath:(nullable NSString *)relativePath
                        password:(nullable NSString *)password
        replacementFilesByRuleID:(nullable NSDictionary<NSString *, NSURL *> *)replacementFiles
                           error:(NSError * _Nullable * _Nullable)error;

/// Formato .dm: contenedor propio de esta app (cabecera "/DMPATCH"), no
/// importable fuera. Exporta un parche existente a un archivo .dm…
- (nullable NSURL *)exportDMFileForPackageID:(NSString *)packageID
                                    password:(nullable NSString *)password
                                       error:(NSError * _Nullable * _Nullable)error;
/// …importa un .dm (lo convierte a un paquete .3105 interno)…
- (nullable WQPatchItem *)importDMFromURL:(NSURL *)sourceURL
                                    error:(NSError * _Nullable * _Nullable)error;
/// …o crea un parche nuevo directamente como .dm (devuelve el archivo .dm
/// para compartirlo; el parche también queda en la lista interna).
- (nullable NSURL *)createDMPatchWithName:(NSString *)name
                                   author:(NSString *)author
                                 password:(nullable NSString *)password
                                isPrivate:(BOOL)isPrivate
                                   bundleID:(NSString *)bundleID
                             relativePath:(NSString *)relativePath
                       replacementFileURL:(NSURL *)replacementFileURL
                                    error:(NSError * _Nullable * _Nullable)error;

/// Como createPatch…, pero con N reglas (p. ej. 2): cada regla es un
/// NSDictionary con bundleID, relativePath y replacementFileURL.
- (nullable WQPatchItem *)createPatchWithName:(NSString *)name
                                       author:(NSString *)author
                                     password:(nullable NSString *)password
                                    isPrivate:(BOOL)isPrivate
                                        rules:(NSArray<NSDictionary *> *)rules
                                        error:(NSError * _Nullable * _Nullable)error;

/// Igual que createDMPatch… pero con N reglas.
- (nullable NSURL *)createDMPatchWithName:(NSString *)name
                                   author:(NSString *)author
                                 password:(nullable NSString *)password
                                isPrivate:(BOOL)isPrivate
                                    rules:(NSArray<NSDictionary *> *)rules
                                    error:(NSError * _Nullable * _Nullable)error;

- (NSArray<NSString *> *)installedAppBundleIdentifiers;

@end

@interface WQPatchesViewController : UITableViewController
@end

FOUNDATION_EXPORT void wq_import_patch3105_url(UIViewController * _Nullable host, NSURL *url);
// DMFILES: abre el creador de parches con este archivo ya elegido
// (bundle ID y ruta relativa prellenados cuando se pueden deducir).
FOUNDATION_EXPORT void wq_present_create_patch_from_file(UIViewController *host, NSString *filePath, BOOL asDM);

NS_ASSUME_NONNULL_END
