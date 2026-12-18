#import "WQPatch3105.h"
#import "DMStyle.h"
#import <CommonCrypto/CommonCrypto.h>
#import <Security/Security.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <AVFoundation/AVFoundation.h>
#import <dlfcn.h>
#import "WQAccess.h"
#import "WQLaunchServices.h"
#import "WQCore.h"
#import "WQDir.h"
#import "WQArchive.h"

// ---- Parches remotos (Supabase) ----------------------------------------------
// Rellena estos dos valores (Supabase → Project Settings → API). La clave es la
// "anon / publishable": es pública por diseño, la protegen las políticas RLS.
// NUNCA pongas aquí la service_role.
#define DM_SUPABASE_URL    @"https://TU-PROYECTO.supabase.co"
#define DM_SUPABASE_ANON   @"TU_ANON_KEY"
#define DM_SUPABASE_BUCKET @"patches"

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wnullability-completeness"
#pragma clang diagnostic ignored "-Wunused-parameter"
#pragma clang diagnostic ignored "-Wsign-compare"

// Configuracion Supabase: si el Info.plist trae DMSupabaseURL / DMSupabaseAnonKey
// (vacio = usar las constantes de arriba), se usan esos valores.
static NSString *DMSupabaseURL(void) {
    NSString *v = [NSBundle.mainBundle.infoDictionary[@"DMSupabaseURL"] isKindOfClass:[NSString class]] ? NSBundle.mainBundle.infoDictionary[@"DMSupabaseURL"] : nil;
    return v.length ? v : DM_SUPABASE_URL;
}
static NSString *DMSupabaseAnon(void) {
    NSString *v = [NSBundle.mainBundle.infoDictionary[@"DMSupabaseAnonKey"] isKindOfClass:[NSString class]] ? NSBundle.mainBundle.infoDictionary[@"DMSupabaseAnonKey"] : nil;
    return v.length ? v : DM_SUPABASE_ANON;
}
static NSString *const kDMRemotePatchesChanged = @"DMRemotePatchesChanged";
static BOOL DMRemoteInMaintenance(NSString *packageID, NSString **message);
static NSString *DMRemoteBadge(NSString *packageID);
static void DMRemoteSync(BOOL force);
static void DMGateBootstrap(void);
static BOOL DMPatchMatchesSelectedMode(WQPatchItem *item);

// Funciones AES-GCM de libcommonCrypto presentes en iOS
extern CCCryptorStatus CCCryptorGCMOneshotEncrypt(
    CCAlgorithm alg,
    const void *key, size_t keyLength,
    const void *iv, size_t ivLength,
    const void *aData, size_t aDataLength,
    const void *dataIn, size_t dataInLength,
    void *cipherOut,
    void *tagOut, size_t tagLength);

extern CCCryptorStatus CCCryptorGCMOneshotDecrypt(
    CCAlgorithm alg,
    const void *key, size_t keyLength,
    const void *iv, size_t ivLength,
    const void *aData, size_t aDataLength,
    const void *dataIn, size_t dataInLength,
    void *dataOut,
    const void *tagIn, size_t tagLength);

static NSString * const kWQPatchErrorDomain = @"cz.kolbi.wqfiles.patch3105";
static const char kWQPatchMagicBytes[10] = { '3', '1', '0', '5', 'P', 'A', 'T', 'C', 'H', '\0' };
// Formato .dm, el de la app antigua de DMFILES: un ZIP con una carpeta
// <NombreDelParche>/patch.json + los archivos como "<indice>_<nombre>".
// (Se sigue aceptando al importar el binario "/DMPATCH" de la versión
// anterior de este formato, por compatibilidad.)
static const char kWQDMagicBytes[8] = { '/', 'D', 'M', 'P', 'A', 'T', 'C', 'H' };
static const uint8_t kWQDMVersion = 1;

// Nombre seguro para archivos/carpetas exportados: el nombre del parche
// sin caracteres de ruta, para que el archivo compartido no salga con un UUID.
static NSString *WQPatchExportBaseName(NSString * _Nullable name, NSString *fallback)
{
    NSString *trimmed = [name stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSMutableString *out = [NSMutableString new];
    NSCharacterSet *bad = [NSCharacterSet characterSetWithCharactersInString:@"/\\:?%*|\"<>"];
    for (NSUInteger i = 0; i < trimmed.length; i++) {
        unichar c = [trimmed characterAtIndex:i];
        if ([bad characterIsMember:c] || c < 0x20) [out appendString:@"-"];
        else [out appendFormat:@"%C", c];
    }
    NSString *clean = [out stringByTrimmingCharactersInSet:
        [NSCharacterSet characterSetWithCharactersInString:@" ."]];
    return clean.length ? clean : fallback;
}
static NSString * const kWQAppContainersRoot = @"/private/var/mobile/Containers/Data/Application";

#pragma mark - Helpers Criptográficos y Validación

static NSError *WQPatchErr(NSInteger code, NSString *msg) {
    return [NSError errorWithDomain:kWQPatchErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: msg}];
}

static NSData *WQSHA256(NSData *data) {
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    return [NSData dataWithBytes:digest length:CC_SHA256_DIGEST_LENGTH];
}

static NSData * _Nullable WQSHA256File(NSURL *url) {
    NSInputStream *stream = [NSInputStream inputStreamWithURL:url];
    if (!stream) return nil;
    [stream open];
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    uint8_t buf[65536];
    while ([stream hasBytesAvailable]) {
        NSInteger read = [stream read:buf maxLength:sizeof(buf)];
        if (read < 0) { [stream close]; return nil; }
        if (read == 0) break;
        CC_SHA256_Update(&ctx, buf, (CC_LONG)read);
    }
    [stream close];
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    return [NSData dataWithBytes:digest length:CC_SHA256_DIGEST_LENGTH];
}

static NSData * _Nullable WQRandomBytes(size_t count) {
    NSMutableData *data = [NSMutableData dataWithLength:count];
    if (SecRandomCopyBytes(kSecRandomDefault, count, data.mutableBytes) != errSecSuccess) {
        return nil;
    }
    return data;
}

static NSData * _Nullable WQDerivePBKDF2Key(NSString *password, NSData *salt, NSUInteger iterations) {
    if (iterations < 100000 || iterations > 1000000) return nil;
    NSData *pwdData = [password dataUsingEncoding:NSUTF8StringEncoding];
    if (!pwdData || pwdData.length > 1024) return nil;
    NSMutableData *derived = [NSMutableData dataWithLength:32];
    int status = CCKeyDerivationPBKDF(
        kCCPBKDF2,
        pwdData.bytes, pwdData.length,
        salt.bytes, salt.length,
        kCCPRFHmacAlgSHA256,
        (uint)iterations,
        derived.mutableBytes, derived.length
    );
    return status == kCCSuccess ? derived : nil;
}

// Formato CryptoKit AES.GCM.SealedBox.combined: [12 bytes IV] + [ciphertext] + [16 bytes Tag]
static NSData * _Nullable WQAESGCMSeal(NSData *plaintext, NSData *key, NSData *aad) {
    if (key.length != 32) return nil;
    NSData *iv = WQRandomBytes(12);
    if (!iv) return nil;
    NSMutableData *cipher = [NSMutableData dataWithLength:plaintext.length];
    NSMutableData *tag = [NSMutableData dataWithLength:16];
    CCCryptorStatus st = CCCryptorGCMOneshotEncrypt(
        kCCAlgorithmAES,
        key.bytes, key.length,
        iv.bytes, iv.length,
        aad.bytes, aad.length,
        plaintext.bytes, plaintext.length,
        cipher.mutableBytes,
        tag.mutableBytes, tag.length
    );
    if (st != kCCSuccess) return nil;
    NSMutableData *combined = [NSMutableData dataWithCapacity:12 + plaintext.length + 16];
    [combined appendData:iv];
    [combined appendData:cipher];
    [combined appendData:tag];
    return combined;
}

static NSData * _Nullable WQAESGCMOpen(NSData *combined, NSData *key, NSData *aad) {
    if (key.length != 32 || combined.length < 28) return nil;
    NSData *iv = [combined subdataWithRange:NSMakeRange(0, 12)];
    NSUInteger cipherLen = combined.length - 28;
    NSData *cipher = [combined subdataWithRange:NSMakeRange(12, cipherLen)];
    NSData *tag = [combined subdataWithRange:NSMakeRange(12 + cipherLen, 16)];
    NSMutableData *plaintext = [NSMutableData dataWithLength:cipherLen];
    CCCryptorStatus st = CCCryptorGCMOneshotDecrypt(
        kCCAlgorithmAES,
        key.bytes, key.length,
        iv.bytes, iv.length,
        aad.bytes, aad.length,
        cipher.bytes, cipherLen,
        plaintext.mutableBytes,
        tag.bytes, 16
    );
    return st == kCCSuccess ? plaintext : nil;
}

static NSString *WQCanonicalPath(NSString *path) {
    NSString *std = [path stringByStandardizingPath];
    if ([std isEqualToString:@"/var"] || [std hasPrefix:@"/var/"]) {
        std = [@"/private" stringByAppendingString:std];
    }
    return std;
}

static BOOL WQIsValidBundleID(NSString *bundleID) {
    if (bundleID.length == 0 || bundleID.length > 255) return NO;
    if ([[NSUUID alloc] initWithUUIDString:bundleID] != nil) return NO;
    NSArray<NSString *> *parts = [bundleID componentsSeparatedByString:@"."];
    if (parts.count < 2) return NO;
    NSCharacterSet *allowed = [NSCharacterSet characterSetWithCharactersInString:
                               @"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-"];
    for (NSString *part in parts) {
        if (part.length == 0) return NO;
        if ([part hasPrefix:@"-"] || [part hasSuffix:@"-"]) return NO;
        if ([part rangeOfCharacterFromSet:[allowed invertedSet]].location != NSNotFound) return NO;
    }
    return YES;
}

static NSString * _Nullable WQCanonicalRelativePath(NSString *raw) {
    NSString *val = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (val.length == 0 || [val lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > 4096) return nil;
    if ([val hasPrefix:@"/"] || [val containsString:@"\\"] || [val containsString:@"//"]) return nil;
    NSArray<NSString *> *comps = [val componentsSeparatedByString:@"/"];
    for (NSString *c in comps) {
        if (c.length == 0 || [c isEqualToString:@"."] || [c isEqualToString:@".."]) return nil;
    }
    return [comps componentsJoinedByString:@"/"];
}

#pragma mark - Modelos

@implementation WQPatchRuleItem
@end

@implementation WQPatchItem
@end

#pragma mark - WQPatchManager

@interface WQPatchManager ()
- (BOOL)isDMData:(NSData *)data;
- (nullable NSDictionary *)dmProjectFromZipURL:(NSURL *)sourceURL error:(NSError **)error;
- (nullable WQPatchItem *)importDMProject:(NSDictionary *)project sourceURL:(NSURL *)sourceURL error:(NSError **)error;
@property (nonatomic, strong) NSFileManager *fm;
@property (nonatomic, strong) NSURL *rootDir;
@property (nonatomic, strong) NSURL *packagesDir;
@property (nonatomic, strong) NSURL *backupsDir;
@property (nonatomic, strong) NSURL *indexURL;
@end

@implementation WQPatchManager

+ (instancetype)sharedManager {
    static WQPatchManager *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[WQPatchManager alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _fm = [NSFileManager defaultManager];
        // Application Support: NO se ve en la app Archivos (Documentos si). Migra lo viejo si existe.
        NSURL *appSupport = [_fm URLsForDirectory:NSApplicationSupportDirectory inDomains:NSUserDomainMask].firstObject;
        _rootDir = [appSupport URLByAppendingPathComponent:@"WQPatches3105" isDirectory:YES];
        NSURL *legacyDocs = [[_fm URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask].firstObject URLByAppendingPathComponent:@"WQPatches3105" isDirectory:YES];
        if (![_fm fileExistsAtPath:_rootDir.path] && [_fm fileExistsAtPath:legacyDocs.path]) {
            [_fm createDirectoryAtURL:_rootDir.URLByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
            [_fm moveItemAtURL:legacyDocs toURL:_rootDir error:nil];
        }
        _packagesDir = [_rootDir URLByAppendingPathComponent:@"Packages" isDirectory:YES];
        _backupsDir = [_rootDir URLByAppendingPathComponent:@"Backups" isDirectory:YES];
        _indexURL = [_rootDir URLByAppendingPathComponent:@"index.json"];
        [self ensureDirectories];
    }
    return self;
}

- (void)ensureDirectories {
    [self.rootDir setResourceValue:@YES forKey:NSURLIsExcludedFromBackupKey error:nil];
    [self.fm createDirectoryAtURL:self.packagesDir withIntermediateDirectories:YES attributes:nil error:nil];
    [self.fm createDirectoryAtURL:self.backupsDir withIntermediateDirectories:YES attributes:nil error:nil];
}

- (NSMutableArray<NSMutableDictionary *> *)loadIndex {
    NSData *data = [NSData dataWithContentsOfURL:self.indexURL];
    if (!data) return [NSMutableArray array];
    NSArray *arr = [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingMutableContainers error:nil];
    return [arr isKindOfClass:[NSMutableArray class]] ? (NSMutableArray *)arr : [NSMutableArray array];
}

- (void)saveIndex:(NSArray<NSDictionary *> *)entries {
    [self ensureDirectories];
    NSData *data = [NSJSONSerialization dataWithJSONObject:entries options:NSJSONWritingPrettyPrinted error:nil];
    if (data) {
        [data writeToURL:self.indexURL atomically:YES];
    }
}

#pragma mark - Codec .3105 (Envelope & Payload)

- (nullable NSDictionary *)parseEnvelopeFromData:(NSData *)data error:(NSError **)error {
    if (data.length <= 10 || memcmp(data.bytes, kWQPatchMagicBytes, 10) != 0) {
        if (error) *error = WQPatchErr(1, @"Formato de archivo .3105 no válido.");
        return nil;
    }
    NSData *plistData = [data subdataWithRange:NSMakeRange(10, data.length - 10)];
    NSDictionary *env = [NSPropertyListSerialization propertyListWithData:plistData
                                                                  options:NSPropertyListImmutable
                                                                   format:nil
                                                                    error:nil];
    if (![env isKindOfClass:[NSDictionary class]]) {
        if (error) *error = WQPatchErr(2, @"Paquete .3105 dañado.");
        return nil;
    }
    NSInteger version = [env[@"schemaVersion"] integerValue];
    // Esquemas 1-3: los de esta app. 4 en adelante: paquetes de versiones más
    // nuevas del formato (mismo sobre y cifrado AES-GCM; el AAD usa la versión
    // del propio archivo, así que no hace falta conocerla). Lo que esta app no
    // sabe aplicar se rechaza regla por regla en decodeProjectFromData.
    if (version < 1 || version > 99) {
        if (error) *error = WQPatchErr(3, [NSString stringWithFormat:@"Versión de esquema .3105 no soportada (v%ld).", (long)version]);
        return nil;
    }
    NSData *fingerprint = env[@"keyFingerprint"];
    NSData *encPayload = env[@"encryptedPayload"];
    if (![fingerprint isKindOfClass:[NSData class]] || fingerprint.length != 32 ||
        ![encPayload isKindOfClass:[NSData class]] || encPayload.length < 28) {
        if (error) *error = WQPatchErr(2, @"Paquete .3105 incompleto o corrupto.");
        return nil;
    }
    return env;
}

- (nullable NSDictionary *)decodeProjectFromData:(NSData *)data
                                        password:(nullable NSString *)password
                                  savedKeyBase64:(nullable NSString *)savedKeyB64
                                   outContentKey:(NSData * _Nullable * _Nullable)outKey
                                           error:(NSError **)error {
    NSDictionary *env = [self parseEnvelopeFromData:data error:error];
    if (!env) return nil;

    NSString *packageID = env[@"packageID"];
    NSInteger schemaVersion = [env[@"schemaVersion"] integerValue];
    BOOL isProtected = [env[@"isPasswordProtected"] boolValue];
    NSData *expectedFingerprint = env[@"keyFingerprint"];
    NSData *contentKey = nil;

    if (savedKeyB64.length > 0 && password.length == 0) {
        contentKey = [[NSData alloc] initWithBase64EncodedString:savedKeyB64 options:0];
    } else if (isProtected) {
        if (password.length == 0) {
            if (error) *error = WQPatchErr(4, @"Este parche requiere contraseña.");
            return nil;
        }
        NSData *salt = env[@"kdfSalt"];
        NSInteger iterations = [env[@"kdfIterations"] integerValue];
        NSData *wrappedKey = env[@"wrappedContentKey"];
        NSInteger keyAADVersion = env[@"keyAADVersion"] ? [env[@"keyAADVersion"] integerValue] : schemaVersion;
        if (![salt isKindOfClass:[NSData class]] || salt.length != 16 ||
            ![wrappedKey isKindOfClass:[NSData class]]) {
            if (error) *error = WQPatchErr(2, @"Metadatos de cifrado inválidos.");
            return nil;
        }
        NSData *wrappingKey = WQDerivePBKDF2Key(password, salt, iterations);
        NSString *aadStr = [NSString stringWithFormat:@"3105PATCH/v%ld/key/%@", (long)keyAADVersion, packageID];
        contentKey = WQAESGCMOpen(wrappedKey, wrappingKey, [aadStr dataUsingEncoding:NSUTF8StringEncoding]);
    } else {
        contentKey = env[@"publicContentKey"];
    }

    if (![contentKey isKindOfClass:[NSData class]] || contentKey.length != 32 ||
        ![WQSHA256(contentKey) isEqualToData:expectedFingerprint]) {
        if (error) *error = WQPatchErr(5, @"Contraseña incorrecta o clave inválida.");
        return nil;
    }

    NSString *payloadAADStr = [NSString stringWithFormat:@"3105PATCH/v%ld/payload/%@", (long)schemaVersion, packageID];
    NSData *plainPayload = WQAESGCMOpen(env[@"encryptedPayload"], contentKey, [payloadAADStr dataUsingEncoding:NSUTF8StringEncoding]);
    if (!plainPayload) {
        if (error) *error = WQPatchErr(5, @"Error al desencriptar el contenido del parche.");
        return nil;
    }

    NSDictionary *payload = [NSPropertyListSerialization propertyListWithData:plainPayload
                                                                      options:NSPropertyListImmutable
                                                                       format:nil
                                                                        error:nil];
    NSDictionary *project = payload[@"project"];
    NSDictionary *digests = payload[@"replacementDigests"];
    if (![project isKindOfClass:[NSDictionary class]] || ![digests isKindOfClass:[NSDictionary class]]) {
        if (error) *error = WQPatchErr(2, @"Estructura interna del parche inválida.");
        return nil;
    }

    NSArray<NSDictionary *> *rules = project[@"rules"] ?: @[];
    // Esquemas nuevos pueden traer reglas o ajustes que esta app no sabe
    // aplicar: se rechazan en vez de aplicar el parche a medias.
    // ("directories" no hace falta: al aplicar se crean las carpetas intermedias).
    NSArray *settings = project[@"settings"];
    if ([settings isKindOfClass:[NSArray class]] && settings.count > 0) {
        if (error) *error = WQPatchErr(3, @"Este parche usa ajustes que esta versión no soporta.");
        return nil;
    }
    for (NSDictionary *rule in rules) {
        NSString *op = rule[@"operation"];
        NSString *kind = rule[@"containerKind"];
        if (([op isKindOfClass:[NSString class]] && ![op isEqualToString:@"replace"]) ||
            ([kind isKindOfClass:[NSString class]] && ![kind isEqualToString:@"application"])) {
            if (error) *error = WQPatchErr(3, @"Este parche usa reglas que esta versión no soporta.");
            return nil;
        }
    }
    for (NSDictionary *rule in rules) {
        NSString *rID = rule[@"id"];
        NSData *repData = rule[@"replacementData"];
        NSData *expectedDigest = digests[rID];
        if (![repData isKindOfClass:[NSData class]] || ![expectedDigest isEqualToData:WQSHA256(repData)]) {
            if (error) *error = WQPatchErr(2, @"Integridad SHA-256 de una regla falló.");
            return nil;
        }
    }

    if (outKey) *outKey = contentKey;
    return project;
}

#pragma mark - Listar, Importar y Crear

- (BOOL)isProjectApplied:(NSString *)projectID {
    NSURL *projDir = [self.backupsDir URLByAppendingPathComponent:projectID isDirectory:YES];
    NSArray<NSURL *> *txDirs = [self.fm contentsOfDirectoryAtURL:projDir
                                       includingPropertiesForKeys:nil
                                                          options:NSDirectoryEnumerationSkipsHiddenFiles
                                                            error:nil];
    for (NSURL *dir in txDirs) {
        NSURL *journalURL = [dir URLByAppendingPathComponent:@"journal.plist"];
        NSDictionary *j = [NSDictionary dictionaryWithContentsOfURL:journalURL];
        NSString *status = j[@"status"];
        if ([status isEqualToString:@"applied"] || [status isEqualToString:@"prepared"]) {
            return YES;
        }
    }
    return NO;
}

- (NSArray<WQPatchItem *> *)allPatches {
    NSArray<NSMutableDictionary *> *entries = [self loadIndex];
    NSMutableArray<WQPatchItem *> *result = [NSMutableArray array];
    for (NSDictionary *entry in entries) {
        NSString *pkgID = entry[@"packageID"];
        NSString *filename = entry[@"filename"];
        if (!pkgID || !filename) continue;
        NSURL *fileURL = [self.packagesDir URLByAppendingPathComponent:filename];
        if (![self.fm fileExistsAtPath:fileURL.path]) continue;

        WQPatchItem *item = [[WQPatchItem alloc] init];
        item.packageID = pkgID;
        item.name = entry[@"name"] ?: filename;
        item.author = entry[@"author"] ?: @"";
        item.schemaVersion = [entry[@"schemaVersion"] integerValue];
        item.isPasswordProtected = [entry[@"isPasswordProtected"] boolValue];
        item.isPrivate = [entry[@"isPrivate"] boolValue];
        item.isUnlocked = !item.isPasswordProtected || ([entry[@"savedContentKeyBase64"] length] > 0);
        item.isApplied = [self isProjectApplied:pkgID];
        item.bundleIdentifiers = entry[@"bundleIdentifiers"] ?: @[];
        item.rulesCount = [entry[@"rulesCount"] integerValue];
        item.fileURL = fileURL;
        [result addObject:item];
    }
    return result;
}

- (nullable WQPatchItem *)importPatchFromURL:(NSURL *)sourceURL
                                    password:(nullable NSString *)password
                                       error:(NSError **)error {
    [self ensureDirectories];
    BOOL scoped = [sourceURL startAccessingSecurityScopedResource];
    NSData *data = [NSData dataWithContentsOfURL:sourceURL];
    if (scoped) [sourceURL stopAccessingSecurityScopedResource];

    if (!data) {
        if (error) *error = WQPatchErr(1, @"No se pudo leer el archivo seleccionado.");
        return nil;
    }

    // Formato .dm propio (/DMPATCH): se importa convirtiéndolo a .3105.
    if ([self isDMData:data]) return [self importDMFromURL:sourceURL error:error];

    NSDictionary *env = [self parseEnvelopeFromData:data error:error];
    if (!env) return nil;

    NSString *pkgID = env[@"packageID"];
    NSInteger schemaVersion = [env[@"schemaVersion"] integerValue];
    BOOL isProtected = [env[@"isPasswordProtected"] boolValue];

    NSString *name = [[sourceURL lastPathComponent] stringByDeletingPathExtension];
    NSString *author = @"";
    BOOL isPrivate = NO;
    NSArray<NSString *> *bundles = @[];
    NSInteger rulesCount = 0;
    NSString *savedKeyB64 = nil;

    if (!isProtected || password.length > 0) {
        NSData *contentKey = nil;
        NSDictionary *project = [self decodeProjectFromData:data
                                                   password:password
                                             savedKeyBase64:nil
                                              outContentKey:&contentKey
                                                      error:error];
        if (!project) return nil;
        name = project[@"name"] ?: name;
        author = project[@"author"] ?: @"";
        isPrivate = [project[@"isPrivate"] boolValue];
        NSMutableOrderedSet *bSet = [NSMutableOrderedSet orderedSetWithArray:project[@"bundleIdentifiers"] ?: @[]];
        for (NSDictionary *r in (project[@"rules"] ?: @[])) {
            if (r[@"bundleID"]) [bSet addObject:r[@"bundleID"]];
        }
        bundles = [bSet array];
        rulesCount = [project[@"rules"] count];
        savedKeyB64 = [contentKey base64EncodedStringWithOptions:0];
    }

    NSString *destFilename = [NSString stringWithFormat:@"%@.3105", pkgID];
    NSURL *destURL = [self.packagesDir URLByAppendingPathComponent:destFilename];
    [data writeToURL:destURL atomically:YES];

    NSMutableArray<NSMutableDictionary *> *entries = [self loadIndex];
    NSMutableDictionary *entry = [@{
        @"packageID": pkgID,
        @"filename": destFilename,
        @"name": name,
        @"author": author,
        @"schemaVersion": @(schemaVersion),
        @"isPasswordProtected": @(isProtected),
        @"isPrivate": @(isPrivate),
        @"bundleIdentifiers": bundles,
        @"rulesCount": @(rulesCount),
        @"savedContentKeyBase64": savedKeyB64 ?: @"",
        @"isAuthorCopy": @NO
    } mutableCopy];

    NSUInteger existingIdx = [entries indexOfObjectPassingTest:^BOOL(NSDictionary *obj, NSUInteger idx, BOOL *stop) {
        return [obj[@"packageID"] isEqualToString:pkgID];
    }];
    if (existingIdx != NSNotFound) {
        entries[existingIdx] = entry;
    } else {
        [entries insertObject:entry atIndex:0];
    }
    [self saveIndex:entries];

    for (WQPatchItem *item in [self allPatches]) {
        if ([item.packageID isEqualToString:pkgID]) return item;
    }
    return nil;
}

- (nullable WQPatchItem *)createPatchWithName:(NSString *)name
                                       author:(NSString *)author
                                     password:(nullable NSString *)password
                                    isPrivate:(BOOL)isPrivate
                                     bundleID:(NSString *)bundleID
                                 relativePath:(NSString *)relativePath
                           replacementFileURL:(NSURL *)replacementFileURL
                                        error:(NSError **)error {
    if (!replacementFileURL) {
        if (error) *error = WQPatchErr(6, @"No se pudo leer un archivo de reemplazo.");
        return nil;
    }
    return [self createPatchWithName:name author:author password:password isPrivate:isPrivate
                               rules:@[@{@"bundleID": bundleID ?: @"", @"relativePath": relativePath ?: @"", @"replacementFileURL": replacementFileURL}]
                               error:error];
}

- (nullable WQPatchItem *)createPatchWithName:(NSString *)name
                                       author:(NSString *)author
                                     password:(nullable NSString *)password
                                    isPrivate:(BOOL)isPrivate
                                        rules:(NSArray<NSDictionary *> *)rules
                                        error:(NSError **)error {
    [self ensureDirectories];
    NSString *cleanName = [name stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *cleanAuthor = [author stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (cleanName.length == 0 || rules.count == 0) {
        if (error) *error = WQPatchErr(6, @"Verifica el nombre y añade al menos una regla.");
        return nil;
    }
    if (isPrivate && password.length == 0) {
        if (error) *error = WQPatchErr(6, @"Un parche privado requiere contraseña.");
        return nil;
    }

    NSMutableArray *ruleDicts = [NSMutableArray new];
    NSMutableDictionary *digests = [NSMutableDictionary dictionary];
    NSMutableOrderedSet *bundleSet = [NSMutableOrderedSet orderedSet];
    for (NSDictionary *r in rules) {
        id bidObj = r[@"bundleID"];
        id relObj = r[@"relativePath"];
        NSURL *url = r[@"replacementFileURL"];
        NSString *b = [bidObj isKindOfClass:[NSString class]]
            ? [(NSString *)bidObj stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] : @"";
        NSString *rel = [relObj isKindOfClass:[NSString class]]
            ? WQCanonicalRelativePath((NSString *)relObj) : nil;
        if (![url isKindOfClass:[NSURL class]] || !WQIsValidBundleID(b) || !rel) {
            if (error) *error = WQPatchErr(6, @"Verifica el Bundle ID, la ruta y el archivo de cada regla.");
            return nil;
        }
        BOOL scoped = [url startAccessingSecurityScopedResource];
        NSData *repData = [NSData dataWithContentsOfURL:url];
        if (scoped) [url stopAccessingSecurityScopedResource];
        if (!repData) {
            if (error) *error = WQPatchErr(6, @"No se pudo leer un archivo de reemplazo.");
            return nil;
        }
        NSString *ruleID = [[NSUUID UUID] UUIDString];
        [ruleDicts addObject:@{
            @"id": ruleID,
            @"bundleID": b,
            @"relativePath": rel,
            @"replacementFilename": url.lastPathComponent,
            @"replacementData": repData
        }];
        digests[ruleID] = WQSHA256(repData);
        [bundleSet addObject:b];
    }
    NSArray<NSString *> *bundles = [bundleSet array];

    NSString *projectID = [[NSUUID UUID] UUIDString];
    NSInteger schemaVersion = 3;
    double nowRef = [NSDate timeIntervalSinceReferenceDate];

    NSDictionary *projectDict = @{
        @"id": projectID,
        @"name": cleanName,
        @"author": cleanAuthor,
        @"isPrivate": @(isPrivate),
        @"createdAt": @(nowRef),
        @"updatedAt": @(nowRef),
        @"bundleIdentifiers": bundles,
        @"directories": @[],
        @"rules": ruleDicts
    };
    NSDictionary *payloadDict = @{
        @"project": projectDict,
        @"replacementDigests": digests
    };

    NSData *payloadBin = [NSPropertyListSerialization dataWithPropertyList:payloadDict
                                                                    format:NSPropertyListBinaryFormat_v1_0
                                                                   options:0
                                                                     error:error];
    if (!payloadBin) return nil;

    NSData *contentKey = WQRandomBytes(32);
    NSString *payloadAAD = [NSString stringWithFormat:@"3105PATCH/v%ld/payload/%@", (long)schemaVersion, projectID];
    NSData *encPayload = WQAESGCMSeal(payloadBin, contentKey, [payloadAAD dataUsingEncoding:NSUTF8StringEncoding]);
    if (!encPayload) {
        if (error) *error = WQPatchErr(6, @"Error al cifrar el paquete.");
        return nil;
    }

    BOOL protected = password.length > 0;
    NSMutableDictionary *envelope = [@{
        @"schemaVersion": @(schemaVersion),
        @"packageID": projectID,
        @"isPasswordProtected": @(protected),
        @"keyFingerprint": WQSHA256(contentKey),
        @"encryptedPayload": encPayload
    } mutableCopy];

    if (protected) {
        NSData *salt = WQRandomBytes(16);
        NSUInteger iterations = 250000;
        NSData *wrappingKey = WQDerivePBKDF2Key(password, salt, iterations);
        NSString *keyAAD = [NSString stringWithFormat:@"3105PATCH/v%ld/key/%@", (long)schemaVersion, projectID];
        NSData *wrappedKey = WQAESGCMSeal(contentKey, wrappingKey, [keyAAD dataUsingEncoding:NSUTF8StringEncoding]);
        if (!wrappedKey) {
            if (error) *error = WQPatchErr(6, @"Error al cifrar con contraseña.");
            return nil;
        }
        envelope[@"keyAADVersion"] = @(schemaVersion);
        envelope[@"kdfSalt"] = salt;
        envelope[@"kdfIterations"] = @(iterations);
        envelope[@"wrappedContentKey"] = wrappedKey;
    } else {
        envelope[@"publicContentKey"] = contentKey;
    }

    NSData *envBin = [NSPropertyListSerialization dataWithPropertyList:envelope
                                                                format:NSPropertyListBinaryFormat_v1_0
                                                               options:0
                                                                 error:error];
    if (!envBin) return nil;

    NSMutableData *finalData = [NSMutableData dataWithBytes:kWQPatchMagicBytes length:10];
    [finalData appendData:envBin];

    NSString *filename = [NSString stringWithFormat:@"%@.3105", projectID];
    NSURL *destURL = [self.packagesDir URLByAppendingPathComponent:filename];
    [finalData writeToURL:destURL atomically:YES];

    NSMutableArray<NSMutableDictionary *> *entries = [self loadIndex];
    NSMutableDictionary *entry = [@{
        @"packageID": projectID,
        @"filename": filename,
        @"name": cleanName,
        @"author": cleanAuthor,
        @"schemaVersion": @(schemaVersion),
        @"isPasswordProtected": @(protected),
        @"isPrivate": @(isPrivate),
        @"bundleIdentifiers": bundles,
        @"rulesCount": @(ruleDicts.count),
        @"savedContentKeyBase64": [contentKey base64EncodedStringWithOptions:0],
        @"isAuthorCopy": @YES
    } mutableCopy];
    [entries insertObject:entry atIndex:0];
    [self saveIndex:entries];

    for (WQPatchItem *item in [self allPatches]) {
        if ([item.packageID isEqualToString:projectID]) return item;
    }
    return nil;
}

#pragma mark - Editar parche

- (BOOL)updatePatchWithPackageID:(NSString *)packageID
                            name:(NSString *)name
                          author:(NSString *)author
                        bundleID:(nullable NSString *)bundleID
                    relativePath:(nullable NSString *)relativePath
                        password:(nullable NSString *)password
                           error:(NSError **)error {
    return [self updatePatchWithPackageID:packageID
                                     name:name
                                   author:author
                                 bundleID:bundleID
                             relativePath:relativePath
                                 password:password
               replacementFilesByRuleID:nil
                                    error:error];
}

- (BOOL)updatePatchWithPackageID:(NSString *)packageID
                            name:(NSString *)name
                          author:(NSString *)author
                        bundleID:(nullable NSString *)bundleID
                    relativePath:(nullable NSString *)relativePath
                        password:(nullable NSString *)password
        replacementFilesByRuleID:(nullable NSDictionary<NSString *, NSURL *> *)replacementFiles
                           error:(NSError **)error {
    if ([self isProjectApplied:packageID]) {
        if (error) *error = WQPatchErr(11, @"Desactiva el parche antes de editarlo.");
        return NO;
    }
    NSMutableArray<NSMutableDictionary *> *entries = [self loadIndex];
    NSUInteger idx = [entries indexOfObjectPassingTest:^BOOL(NSDictionary *obj, NSUInteger i, BOOL *stop) {
        (void)i; (void)stop;
        return [obj[@"packageID"] isEqualToString:packageID];
    }];
    if (idx == NSNotFound) {
        if (error) *error = WQPatchErr(1, @"Parche no encontrado.");
        return NO;
    }
    NSMutableDictionary *entry = entries[idx];
    NSURL *fileURL = [self.packagesDir URLByAppendingPathComponent:entry[@"filename"]];
    NSData *data = [NSData dataWithContentsOfURL:fileURL];
    if (!data) {
        if (error) *error = WQPatchErr(1, @"No se encontró el archivo .3105 guardado.");
        return NO;
    }
    NSDictionary *env = [self parseEnvelopeFromData:data error:error];
    if (!env) return NO;
    NSData *contentKey = nil;
    NSDictionary *project = [self decodeProjectFromData:data
                                               password:password
                                         savedKeyBase64:entry[@"savedContentKeyBase64"]
                                          outContentKey:&contentKey
                                                  error:error];
    if (!project) return NO;
    if ([project[@"isPrivate"] boolValue] && ![entry[@"isAuthorCopy"] boolValue]) {
        if (error) *error = WQPatchErr(6, @"Este parche privado no se puede editar.");
        return NO;
    }

    NSString *cleanName = [name stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *cleanAuthor = [author stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] ?: @"";
    if (cleanName.length == 0) {
        if (error) *error = WQPatchErr(6, @"El nombre no puede estar vacío.");
        return NO;
    }

    NSMutableDictionary *newProject = [project mutableCopy];
    newProject[@"name"] = cleanName;
    newProject[@"author"] = cleanAuthor;
    newProject[@"updatedAt"] = @([NSDate timeIntervalSinceReferenceDate]);
    NSMutableArray *rules = [(project[@"rules"] ?: @[]) mutableCopy];
    NSString *newBundle = nil;

    if (bundleID.length > 0 || relativePath.length > 0) {
        if (rules.count != 1) {
            if (error) *error = WQPatchErr(6, @"Solo se puede cambiar el destino de parches con una regla.");
            return NO;
        }
        NSMutableDictionary *rule = [rules[0] mutableCopy];
        if (bundleID.length > 0) {
            NSString *cleanBundle = [bundleID stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if (!WQIsValidBundleID(cleanBundle)) {
                if (error) *error = WQPatchErr(6, @"Bundle ID no válido.");
                return NO;
            }
            rule[@"bundleID"] = cleanBundle;
            newProject[@"bundleIdentifiers"] = @[cleanBundle];
            newBundle = cleanBundle;
        }
        if (relativePath.length > 0) {
            NSString *cleanRel = WQCanonicalRelativePath(relativePath);
            if (!cleanRel) {
                if (error) *error = WQPatchErr(6, @"Ruta relativa no válida.");
                return NO;
            }
            rule[@"relativePath"] = cleanRel;
        }
        rules[0] = rule;
    }

    // Cambiar el archivo de reemplazo de las reglas indicadas (vale también
    // para parches de varias reglas; el destino bundleID/ruta no se toca).
    if (replacementFiles.count) {
        for (NSUInteger i = 0; i < rules.count; i++) {
            NSMutableDictionary *rule = [rules[i] mutableCopy];
            NSURL *url = rule[@"id"] ? replacementFiles[rule[@"id"]] : nil;
            if (!url) { rules[i] = rule; continue; }
            BOOL scoped = [url startAccessingSecurityScopedResource];
            NSData *rep = [NSData dataWithContentsOfURL:url];
            if (scoped) [url stopAccessingSecurityScopedResource];
            if (!rep) {
                if (error) *error = WQPatchErr(6, @"No se pudo leer el archivo de reemplazo.");
                return NO;
            }
            rule[@"replacementData"] = rep;
            rule[@"replacementFilename"] = url.lastPathComponent;
            rules[i] = rule;
        }
    }
    newProject[@"rules"] = rules;

    NSMutableDictionary *digests = [NSMutableDictionary dictionary];
    for (NSDictionary *rule in rules) {
        NSData *rep = rule[@"replacementData"];
        if ([rep isKindOfClass:[NSData class]] && rule[@"id"]) digests[rule[@"id"]] = WQSHA256(rep);
    }
    NSDictionary *payloadDict = @{ @"project": newProject, @"replacementDigests": digests };
    NSData *payloadBin = [NSPropertyListSerialization dataWithPropertyList:payloadDict
                                                                    format:NSPropertyListBinaryFormat_v1_0
                                                                   options:0
                                                                     error:error];
    if (!payloadBin) return NO;

    NSInteger schemaVersion = [env[@"schemaVersion"] integerValue];
    NSString *pkgID = env[@"packageID"];
    NSString *payloadAAD = [NSString stringWithFormat:@"3105PATCH/v%ld/payload/%@", (long)schemaVersion, pkgID];
    NSData *encPayload = WQAESGCMSeal(payloadBin, contentKey, [payloadAAD dataUsingEncoding:NSUTF8StringEncoding]);
    if (!encPayload) {
        if (error) *error = WQPatchErr(6, @"Error al cifrar el paquete.");
        return NO;
    }
    NSMutableDictionary *newEnv = [env mutableCopy];
    newEnv[@"encryptedPayload"] = encPayload;
    NSData *envBin = [NSPropertyListSerialization dataWithPropertyList:newEnv
                                                                format:NSPropertyListBinaryFormat_v1_0
                                                               options:0
                                                                 error:error];
    if (!envBin) return NO;
    NSMutableData *finalData = [NSMutableData dataWithBytes:kWQPatchMagicBytes length:10];
    [finalData appendData:envBin];
    if (![finalData writeToURL:fileURL atomically:YES]) {
        if (error) *error = WQPatchErr(6, @"No se pudo guardar el parche editado.");
        return NO;
    }

    entry[@"name"] = cleanName;
    entry[@"author"] = cleanAuthor;
    if (newBundle) entry[@"bundleIdentifiers"] = @[newBundle];
    entry[@"savedContentKeyBase64"] = [contentKey base64EncodedStringWithOptions:0];
    [self saveIndex:entries];
    return YES;
}

#pragma mark - Formato .dm (/DMPATCH, solo esta app)

- (BOOL)isDMData:(NSData *)data {
    if (data.length >= 4 && memcmp(data.bytes, "PK\003\004", 4) == 0) return YES;   // ZIP .dm de la app antigua
    if (data.length < 9) return NO;
    if (memcmp(data.bytes, kWQDMagicBytes, 8) != 0) return NO;
    return ((const uint8_t *)data.bytes)[8] == kWQDMVersion;
}

- (nullable NSURL *)exportDMFileForPackageID:(NSString *)packageID
                                    password:(nullable NSString *)password
                                       error:(NSError **)error {
    [self ensureDirectories];
    NSMutableArray<NSMutableDictionary *> *entries = [self loadIndex];
    NSUInteger idx = [entries indexOfObjectPassingTest:^BOOL(NSDictionary *obj, NSUInteger i, BOOL *stop) {
        (void)i; (void)stop;
        return [obj[@"packageID"] isEqualToString:packageID];
    }];
    if (idx == NSNotFound) {
        if (error) *error = WQPatchErr(1, @"Parche no encontrado.");
        return nil;
    }
    NSDictionary *entry = entries[idx];
    NSURL *fileURL = [self.packagesDir URLByAppendingPathComponent:entry[@"filename"]];
    NSData *data = [NSData dataWithContentsOfURL:fileURL];
    if (!data) {
        if (error) *error = WQPatchErr(1, @"No se encontró el archivo .3105 guardado.");
        return nil;
    }
    NSData *contentKey = nil;
    NSDictionary *project = [self decodeProjectFromData:data
                                                password:password
                                          savedKeyBase64:entry[@"savedContentKeyBase64"]
                                           outContentKey:&contentKey
                                                   error:error];
    if (!project) return nil;

    // Estructura .dm de la app antigua: un ZIP con la carpeta del parche
    // (<Nombre>/patch.json + archivos "<indice>_<nombre>", como el exportado
    // M-HoloArmasFLASH.dm), para que abran igual en ambas apps.
    NSString *folderName = WQPatchExportBaseName(project[@"name"] ?: entry[@"name"], packageID);
    NSString *stageRoot = [self.packagesDir.path stringByAppendingPathComponent:
        [NSString stringWithFormat:@"_dmstage-%@", [[NSUUID UUID] UUIDString]]];
    NSString *folder = [stageRoot stringByAppendingPathComponent:folderName];
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil]) {
        if (error) *error = WQPatchErr(6, @"No se pudo preparar la exportación .dm.");
        return nil;
    }
    NSArray *rules = [project[@"rules"] isKindOfClass:[NSArray class]] ? project[@"rules"] : @[];
    NSMutableArray *filesJSON = [NSMutableArray new];
    for (NSUInteger i = 0; i < rules.count; i++) {
        NSDictionary *rule = rules[i];
        NSString *srcName = rule[@"replacementFilename"];
        if (![srcName isKindOfClass:[NSString class]] || !srcName.length)
            srcName = [rule[@"relativePath"] lastPathComponent] ?: @"archivo";
        srcName = [NSString stringWithFormat:@"%lu_%@", (unsigned long)i, srcName.lastPathComponent];
        NSData *rep = [rule[@"replacementData"] isKindOfClass:[NSData class]] ? rule[@"replacementData"] : [NSData data];
        [rep writeToFile:[folder stringByAppendingPathComponent:srcName] atomically:YES];
        [filesJSON addObject:@{@"source": srcName, @"target": rule[@"relativePath"] ?: @""}];
    }
    NSString *bid = @"";
    if ([project[@"bundleIdentifiers"] isKindOfClass:[NSArray class]] && [project[@"bundleIdentifiers"] count])
        bid = project[@"bundleIdentifiers"][0];
    else if ([rules.firstObject[@"bundleID"] isKindOfClass:[NSString class]])
        bid = rules.firstObject[@"bundleID"];
    NSDictionary *patchJSON = @{
        @"name": project[@"name"] ?: folderName,
        @"bundleID": bid ?: @"",
        @"files": filesJSON
    };
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:patchJSON
                                                       options:NSJSONWritingPrettyPrinted | NSJSONWritingWithoutEscapingSlashes
                                                         error:nil];
    [jsonData writeToFile:[folder stringByAppendingPathComponent:@"patch.json"] atomically:YES];

    NSURL *destURL = [self.packagesDir URLByAppendingPathComponent:[folderName stringByAppendingString:@".dm"]];
    [fm removeItemAtURL:destURL error:nil];
    NSString *zipErr = nil;
    NSUInteger skipped = 0;
    BOOL ok = wq_zip_write(@[folder], destURL.path, wq_archive_posix_io(), nil, nil, &skipped, &zipErr);
    [fm removeItemAtPath:stageRoot error:nil];
    if (!ok) {
        if (error) *error = WQPatchErr(6, zipErr ?: @"No se pudo escribir el archivo .dm.");
        return nil;
    }
    return destURL;
}

- (nullable WQPatchItem *)importDMFromURL:(NSURL *)sourceURL
                                    error:(NSError **)error {
    [self ensureDirectories];
    BOOL scoped = [sourceURL startAccessingSecurityScopedResource];
    NSData *data = [NSData dataWithContentsOfURL:sourceURL];
    if (scoped) [sourceURL stopAccessingSecurityScopedResource];
    if (!data) {
        if (error) *error = WQPatchErr(1, @"No se pudo leer el archivo seleccionado.");
        return nil;
    }
    if (![self isDMData:data]) {
        if (error) *error = WQPatchErr(1, @"El archivo no es un parche .dm (falta la cabecera /DMPATCH).");
        return nil;
    }
    // .dm con estructura de la app antigua: ZIP con patch.json dentro.
    if (data.length >= 4 && memcmp(data.bytes, "PK\003\004", 4) == 0) {
        NSDictionary *zipProject = [self dmProjectFromZipURL:sourceURL error:error];
        if (!zipProject) return nil;
        return [self importDMProject:zipProject sourceURL:sourceURL error:error];
    }
    NSData *payloadData = [data subdataWithRange:NSMakeRange(9, data.length - 9)];
    NSDictionary *payload = [NSPropertyListSerialization propertyListWithData:payloadData
                                                                    options:0
                                                                     format:nil
                                                                      error:error];
    NSDictionary *project = [payload isKindOfClass:[NSDictionary class]] ? payload[@"project"] : nil;
    NSArray *rules = [project[@"rules"] isKindOfClass:[NSArray class]] ? project[@"rules"] : nil;
    if (![project isKindOfClass:[NSDictionary class]] || rules.count == 0) {
        if (error && !*error) *error = WQPatchErr(1, @"El parche .dm no contiene reglas válidas.");
        return nil;
    }
    for (NSDictionary *rule in rules) {
        if (![rule isKindOfClass:[NSDictionary class]] || !rule[@"bundleID"]
            || !rule[@"relativePath"] || ![rule[@"replacementData"] isKindOfClass:[NSData class]]) {
            if (error) *error = WQPatchErr(1, @"El parche .dm tiene una regla incompleta.");
            return nil;
        }
    }

    return [self importDMProject:project sourceURL:sourceURL error:error];
}

- (nullable WQPatchItem *)importDMProject:(NSDictionary *)project
                               sourceURL:(NSURL *)sourceURL
                                   error:(NSError **)error {
    NSArray *rules = [project[@"rules"] isKindOfClass:[NSArray class]] ? project[@"rules"] : nil;
    for (NSDictionary *rule in rules) {
        if (![rule isKindOfClass:[NSDictionary class]] || !rule[@"bundleID"]
            || !rule[@"relativePath"] || ![rule[@"replacementData"] isKindOfClass:[NSData class]]) {
            if (error) *error = WQPatchErr(1, @"El parche .dm tiene una regla incompleta.");
            return nil;
        }
    }
    // Se convierte a un paquete .3105 interno nuevo (id nuevo) para que
    // aplicar/restaurar/editar funcionen igual que con cualquier parche.
    NSString *newID = [[NSUUID UUID] UUIDString];
    NSInteger schemaVersion = 3;
    NSMutableDictionary *newProject = [project mutableCopy];
    newProject[@"id"] = newID;
    NSMutableDictionary *digests = [NSMutableDictionary dictionary];
    NSMutableArray *newRules = [NSMutableArray new];
    for (NSDictionary *orig in rules) {
        NSMutableDictionary *rule = [orig mutableCopy];
        if (!rule[@"id"]) rule[@"id"] = [[NSUUID UUID] UUIDString];
        digests[rule[@"id"]] = WQSHA256(rule[@"replacementData"]);
        [newRules addObject:rule];
    }
    newProject[@"rules"] = newRules;
    NSDictionary *payloadDict = @{ @"project": newProject, @"replacementDigests": digests };
    NSData *payloadBin = [NSPropertyListSerialization dataWithPropertyList:payloadDict
                                                                     format:NSPropertyListBinaryFormat_v1_0
                                                                    options:0
                                                                      error:error];
    if (!payloadBin) return nil;
    NSData *contentKey = WQRandomBytes(32);
    NSString *payloadAAD = [NSString stringWithFormat:@"3105PATCH/v%ld/payload/%@", (long)schemaVersion, newID];
    NSData *encPayload = WQAESGCMSeal(payloadBin, contentKey, [payloadAAD dataUsingEncoding:NSUTF8StringEncoding]);
    if (!encPayload) {
        if (error) *error = WQPatchErr(6, @"Error al cifrar el paquete.");
        return nil;
    }
    NSDictionary *envelope = @{
        @"schemaVersion": @(schemaVersion),
        @"packageID": newID,
        @"isPasswordProtected": @NO,
        @"keyFingerprint": WQSHA256(contentKey),
        @"encryptedPayload": encPayload,
        @"publicContentKey": contentKey
    };
    NSData *envBin = [NSPropertyListSerialization dataWithPropertyList:envelope
                                                                 format:NSPropertyListBinaryFormat_v1_0
                                                                options:0
                                                                  error:error];
    if (!envBin) return nil;
    NSMutableData *finalData = [NSMutableData dataWithBytes:kWQPatchMagicBytes length:10];
    [finalData appendData:envBin];
    NSString *filename = [NSString stringWithFormat:@"%@.3105", newID];
    NSURL *destURL = [self.packagesDir URLByAppendingPathComponent:filename];
    if (![finalData writeToURL:destURL atomically:YES]) {
        if (error) *error = WQPatchErr(6, @"No se pudo guardar el parche importado.");
        return nil;
    }

    NSString *fallbackName = [[sourceURL lastPathComponent] stringByDeletingPathExtension];
    NSMutableOrderedSet *bSet = [NSMutableOrderedSet orderedSetWithArray:project[@"bundleIdentifiers"] ?: @[]];
    for (NSDictionary *r in newRules) if (r[@"bundleID"]) [bSet addObject:r[@"bundleID"]];
    NSMutableDictionary *entry = [@{
        @"packageID": newID,
        @"filename": filename,
        @"name": project[@"name"] ?: fallbackName,
        @"author": project[@"author"] ?: @"",
        @"schemaVersion": @(schemaVersion),
        @"isPasswordProtected": @NO,
        @"isPrivate": project[@"isPrivate"] ?: @NO,
        @"bundleIdentifiers": [bSet array],
        @"rulesCount": @(newRules.count),
        @"savedContentKeyBase64": [contentKey base64EncodedStringWithOptions:0],
        @"isAuthorCopy": @NO
    } mutableCopy];
    NSMutableArray<NSMutableDictionary *> *entries = [self loadIndex];
    [entries insertObject:entry atIndex:0];
    [self saveIndex:entries];

    for (WQPatchItem *item in [self allPatches]) {
        if ([item.packageID isEqualToString:newID]) return item;
    }
    return nil;
}

- (nullable NSURL *)createDMPatchWithName:(NSString *)name
                                   author:(NSString *)author
                                 password:(nullable NSString *)password
                                isPrivate:(BOOL)isPrivate
                                   bundleID:(NSString *)bundleID
                             relativePath:(NSString *)relativePath
                       replacementFileURL:(NSURL *)replacementFileURL
                                    error:(NSError **)error {
    WQPatchItem *item = [self createPatchWithName:name
                                           author:author
                                         password:password
                                        isPrivate:isPrivate
                                           bundleID:bundleID
                                     relativePath:relativePath
                               replacementFileURL:replacementFileURL
                                            error:error];
    if (!item) return nil;
    return [self exportDMFileForPackageID:item.packageID password:password error:error];
}

// Lee un .dm con estructura de la app antigua (ZIP: carpeta/patch.json +
// archivos "<indice>_<nombre>") y devuelve el proyecto equivalente.
- (nullable NSDictionary *)dmProjectFromZipURL:(NSURL *)sourceURL error:(NSError **)error {
    [self ensureDirectories];
    BOOL scoped = [sourceURL startAccessingSecurityScopedResource];
    NSString *tmp = [self.packagesDir.path stringByAppendingPathComponent:
        [NSString stringWithFormat:@"_dmimport-%@", [[NSUUID UUID] UUIDString]]];
    [[NSFileManager defaultManager] createDirectoryAtPath:tmp withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *zipErr = nil;
    NSUInteger files = 0, skipped = 0;
    BOOL ok = wq_zip_extract(sourceURL.path, tmp, wq_archive_posix_io(), 1024ULL * 1024 * 1024, nil, nil, &files, &skipped, &zipErr);
    if (scoped) [sourceURL stopAccessingSecurityScopedResource];
    if (!ok) {
        if (error) *error = WQPatchErr(1, zipErr ?: @"No se pudo leer el archivo .dm.");
        [[NSFileManager defaultManager] removeItemAtPath:tmp error:nil];
        return nil;
    }
    // Buscar el patch.json (carpeta del parche dentro del ZIP).
    NSString *patchJSONPath = nil;
    NSDirectoryEnumerator *en = [[NSFileManager defaultManager] enumeratorAtPath:tmp];
    for (NSString *rel in en) {
        if ([rel.lastPathComponent isEqualToString:@"patch.json"]) { patchJSONPath = [tmp stringByAppendingPathComponent:rel]; break; }
    }
    NSData *jsonData = patchJSONPath ? [NSData dataWithContentsOfFile:patchJSONPath] : nil;
    NSDictionary *json = jsonData ? [NSJSONSerialization JSONObjectWithData:jsonData options:0 error:nil] : nil;
    if (![json isKindOfClass:[NSDictionary class]] || ![json[@"files"] isKindOfClass:[NSArray class]] || [json[@"files"] count] == 0) {
        if (error) *error = WQPatchErr(1, @"El .dm no contiene un patch.json válido.");
        [[NSFileManager defaultManager] removeItemAtPath:tmp error:nil];
        return nil;
    }
    NSString *folder = patchJSONPath.stringByDeletingLastPathComponent;
    NSString *bid = [json[@"bundleID"] isKindOfClass:[NSString class]] ? json[@"bundleID"] : @"";
    NSMutableArray *rules = [NSMutableArray new];
    for (NSDictionary *f in json[@"files"]) {
        if (![f isKindOfClass:[NSDictionary class]]) continue;
        NSString *src = [f[@"source"] isKindOfClass:[NSString class]] ? f[@"source"] : @"";
        NSString *target = [f[@"target"] isKindOfClass:[NSString class]] ? f[@"target"] : @"";
        NSString *fileBid = [f[@"bundleID"] isKindOfClass:[NSString class]] ? f[@"bundleID"] : bid;
        if (!src.length || !target.length || !fileBid.length) continue;
        NSData *data = [NSData dataWithContentsOfFile:[folder stringByAppendingPathComponent:src.lastPathComponent]];
        if (!data) continue;
        [rules addObject:@{
            @"bundleID": fileBid,
            @"relativePath": target,
            @"replacementFilename": src.lastPathComponent,
            @"replacementData": data
        }];
    }
    [[NSFileManager defaultManager] removeItemAtPath:tmp error:nil];
    if (rules.count == 0) {
        if (error) *error = WQPatchErr(1, @"El .dm no contiene archivos de parche legibles.");
        return nil;
    }
    NSMutableOrderedSet *bSet = [NSMutableOrderedSet orderedSet];
    for (NSDictionary *r in rules) [bSet addObject:r[@"bundleID"]];
    return @{
        @"name": [json[@"name"] isKindOfClass:[NSString class]] ? json[@"name"] : folder.lastPathComponent,
        @"author": [json[@"author"] isKindOfClass:[NSString class]] ? json[@"author"] : @"",
        @"isPrivate": @NO,
        @"bundleIdentifiers": [bSet array],
        @"rules": rules
    };
}

- (nullable NSURL *)createDMPatchWithName:(NSString *)name
                                   author:(NSString *)author
                                 password:(nullable NSString *)password
                                isPrivate:(BOOL)isPrivate
                                    rules:(NSArray<NSDictionary *> *)rules
                                    error:(NSError **)error {
    WQPatchItem *item = [self createPatchWithName:name
                                           author:author
                                         password:password
                                        isPrivate:isPrivate
                                            rules:rules
                                            error:error];
    if (!item) return nil;
    return [self exportDMFileForPackageID:item.packageID password:password error:error];
}

#pragma mark - Leer Contenido de .3105

- (nullable NSArray<WQPatchRuleItem *> *)unlockAndReadRulesForPackageID:(NSString *)packageID
                                                               password:(nullable NSString *)password
                                                                  error:(NSError **)error {
    NSMutableArray<NSMutableDictionary *> *entries = [self loadIndex];
    NSUInteger idx = [entries indexOfObjectPassingTest:^BOOL(NSDictionary *obj, NSUInteger i, BOOL *stop) {
        return [obj[@"packageID"] isEqualToString:packageID];
    }];
    if (idx == NSNotFound) {
        if (error) *error = WQPatchErr(1, @"Parche no encontrado.");
        return nil;
    }

    NSMutableDictionary *entry = entries[idx];
    NSURL *fileURL = [self.packagesDir URLByAppendingPathComponent:entry[@"filename"]];
    NSData *data = [NSData dataWithContentsOfURL:fileURL];
    NSData *contentKey = nil;
    NSDictionary *project = [self decodeProjectFromData:data
                                               password:password
                                         savedKeyBase64:entry[@"savedContentKeyBase64"]
                                          outContentKey:&contentKey
                                                  error:error];
    if (!project) return nil;

    entry[@"name"] = project[@"name"] ?: entry[@"name"];
    entry[@"author"] = project[@"author"] ?: @"";
    entry[@"isPrivate"] = project[@"isPrivate"] ?: @NO;
    NSMutableOrderedSet *bSet = [NSMutableOrderedSet orderedSetWithArray:project[@"bundleIdentifiers"] ?: @[]];
    for (NSDictionary *r in (project[@"rules"] ?: @[])) {
        if (r[@"bundleID"]) [bSet addObject:r[@"bundleID"]];
    }
    entry[@"bundleIdentifiers"] = [bSet array];
    entry[@"rulesCount"] = @([project[@"rules"] count]);
    entry[@"savedContentKeyBase64"] = [contentKey base64EncodedStringWithOptions:0];
    [self saveIndex:entries];

    BOOL isPrivate = [project[@"isPrivate"] boolValue];
    BOOL isAuthorCopy = [entry[@"isAuthorCopy"] boolValue];
    if (isPrivate && !isAuthorCopy) {
        return @[];
    }

    NSMutableArray<WQPatchRuleItem *> *items = [NSMutableArray array];
    for (NSDictionary *r in (project[@"rules"] ?: @[])) {
        WQPatchRuleItem *ri = [[WQPatchRuleItem alloc] init];
        ri.ruleID = r[@"id"] ?: @"";
        ri.bundleID = r[@"bundleID"] ?: @"";
        ri.relativePath = r[@"relativePath"] ?: @"";
        ri.replacementFilename = r[@"replacementFilename"] ?: @"";
        ri.byteCount = [(NSData *)r[@"replacementData"] length];
        [items addObject:ri];
    }
    return items;
}

#pragma mark - Aplicar y Restaurar (Toggle On/Off)

- (BOOL)setPatchActive:(BOOL)active
             packageID:(NSString *)packageID
              password:(nullable NSString *)password
                 error:(NSError **)error {
    NSMutableArray<NSMutableDictionary *> *entries = [self loadIndex];
    NSUInteger idx = [entries indexOfObjectPassingTest:^BOOL(NSDictionary *obj, NSUInteger i, BOOL *stop) {
        return [obj[@"packageID"] isEqualToString:packageID];
    }];
    if (idx == NSNotFound) {
        if (error) *error = WQPatchErr(1, @"Parche no encontrado.");
        return NO;
    }

    NSMutableDictionary *entry = entries[idx];
    if (active) {
        NSString *maintMessage = nil;
        if (![self isProjectApplied:packageID] && DMRemoteInMaintenance(packageID, &maintMessage)) {
            if (error) *error = WQPatchErr(12, maintMessage.length ? maintMessage : @"Este parche está en mantenimiento. Inténtalo más tarde.");
            return NO;
        }
        if ([self isProjectApplied:packageID]) return YES;

        NSURL *fileURL = [self.packagesDir URLByAppendingPathComponent:entry[@"filename"]];
        NSData *data = [NSData dataWithContentsOfURL:fileURL];
        NSData *contentKey = nil;
        NSDictionary *project = [self decodeProjectFromData:data
                                                   password:password
                                             savedKeyBase64:entry[@"savedContentKeyBase64"]
                                              outContentKey:&contentKey
                                                      error:error];
        if (!project) return NO;

        entry[@"savedContentKeyBase64"] = [contentKey base64EncodedStringWithOptions:0];
        [self saveIndex:entries];

        NSArray<NSDictionary *> *rules = project[@"rules"] ?: @[];
        if (rules.count == 0) {
            if (error) *error = WQPatchErr(7, @"El parche no contiene reglas para aplicar.");
            return NO;
        }

        // Resolver contenedores de apps
        NSMutableDictionary<NSString *, NSString *> *roots = [NSMutableDictionary dictionary];
        for (NSDictionary *rule in rules) {
            NSString *bid = rule[@"bundleID"];
            if (!roots[bid]) {
                NSString *cPath = [self resolveContainerPathForBundleID:bid];
                if (!cPath) {
                    if (error) *error = WQPatchErr(8, [NSString stringWithFormat:@"App no encontrada: %@", bid]);
                    return NO;
                }
                wq_grant(cPath);
                roots[bid] = cPath;
            }
        }

        NSString *txID = [[NSUUID UUID] UUIDString];
        NSURL *txDir = [[self.backupsDir URLByAppendingPathComponent:packageID isDirectory:YES]
                        URLByAppendingPathComponent:txID isDirectory:YES];
        [self.fm createDirectoryAtURL:txDir withIntermediateDirectories:YES attributes:nil error:nil];

        NSMutableArray<NSDictionary *> *records = [NSMutableArray array];
        for (NSDictionary *rule in rules) {
            NSString *rID = rule[@"id"];
            NSString *bid = rule[@"bundleID"];
            NSString *relPath = WQCanonicalRelativePath(rule[@"relativePath"]);
            NSData *repData = rule[@"replacementData"];
            NSString *rootPath = roots[bid];
            NSString *targetPath = WQCanonicalPath([rootPath stringByAppendingPathComponent:relPath]);
            if (!relPath || ![targetPath hasPrefix:[rootPath stringByAppendingString:@"/"]]) {
                if (error) *error = WQPatchErr(9, @"Ruta destino insegura en el parche.");
                return NO;
            }

            NSURL *targetURL = [NSURL fileURLWithPath:targetPath];
            BOOL existed = [self.fm fileExistsAtPath:targetPath];
            NSMutableDictionary *rec = [@{
                @"ruleID": rID,
                @"bundleID": bid,
                @"relativePath": relPath,
                @"containerFingerprint": WQSHA256([rootPath dataUsingEncoding:NSUTF8StringEncoding]),
                @"originalExisted": @(existed),
                @"replacementDigest": WQSHA256(repData)
            } mutableCopy];

            if (existed) {
                NSString *bakName = [NSString stringWithFormat:@"%@.original", rID];
                NSURL *bakURL = [txDir URLByAppendingPathComponent:bakName];
                if (![self.fm copyItemAtURL:targetURL toURL:bakURL error:error]) return NO;
                rec[@"backupFilename"] = bakName;
                NSData *origDigest = WQSHA256File(bakURL);
                if (origDigest) rec[@"originalDigest"] = origDigest;
            }
            [records addObject:rec];
        }

        NSURL *journalURL = [txDir URLByAppendingPathComponent:@"journal.plist"];
        NSMutableDictionary *journal = [@{
            @"schemaVersion": @2,
            @"transactionID": txID,
            @"projectID": packageID,
            @"createdAt": @([NSDate timeIntervalSinceReferenceDate]),
            @"status": @"prepared",
            @"records": records,
            @"createdDirectories": @[]
        } mutableCopy];
        NSData *jBin = [NSPropertyListSerialization dataWithPropertyList:journal
                                                                  format:NSPropertyListBinaryFormat_v1_0
                                                                 options:0
                                                                   error:nil];
        [jBin writeToURL:journalURL atomically:YES];

        // Escribir archivos parcheados
        for (NSDictionary *rule in rules) {
            NSString *bid = rule[@"bundleID"];
            NSString *relPath = WQCanonicalRelativePath(rule[@"relativePath"]);
            NSData *repData = rule[@"replacementData"];
            NSString *targetPath = [roots[bid] stringByAppendingPathComponent:relPath];
            NSString *parentDir = [targetPath stringByDeletingLastPathComponent];
            [self.fm createDirectoryAtPath:parentDir withIntermediateDirectories:YES attributes:nil error:nil];
            if (![repData writeToFile:targetPath options:NSDataWritingAtomic error:error]) {
                return NO;
            }
        }

        journal[@"status"] = @"applied";
        NSData *appliedBin = [NSPropertyListSerialization dataWithPropertyList:journal
                                                                        format:NSPropertyListBinaryFormat_v1_0
                                                                       options:0
                                                                         error:nil];
        [appliedBin writeToURL:journalURL atomically:YES];
        return YES;
    } else {
        // Restaurar originales
        NSURL *projDir = [self.backupsDir URLByAppendingPathComponent:packageID isDirectory:YES];
        NSArray<NSURL *> *txDirs = [self.fm contentsOfDirectoryAtURL:projDir
                                           includingPropertiesForKeys:nil
                                                              options:NSDirectoryEnumerationSkipsHiddenFiles
                                                                error:nil];
        for (NSURL *txDir in txDirs) {
            NSURL *journalURL = [txDir URLByAppendingPathComponent:@"journal.plist"];
            NSMutableDictionary *journal = [[NSDictionary dictionaryWithContentsOfURL:journalURL] mutableCopy];
            NSString *status = journal[@"status"];
            if (![status isEqualToString:@"applied"] && ![status isEqualToString:@"prepared"]) continue;

            NSArray<NSDictionary *> *records = journal[@"records"] ?: @[];
            for (NSDictionary *rec in [records reverseObjectEnumerator]) {
                NSString *bid = rec[@"bundleID"];
                NSString *relPath = WQCanonicalRelativePath(rec[@"relativePath"]);
                NSString *rootPath = [self resolveContainerPathForBundleID:bid];
                if (!rootPath || !relPath) {
                    if (error) *error = WQPatchErr(10, [NSString stringWithFormat:@"Contenedor no disponible para %@", bid]);
                    return NO;
                }
                NSString *targetPath = [rootPath stringByAppendingPathComponent:relPath];
                NSURL *targetURL = [NSURL fileURLWithPath:targetPath];
                if ([rec[@"originalExisted"] boolValue]) {
                    NSString *bakName = rec[@"backupFilename"];
                    NSURL *bakURL = [txDir URLByAppendingPathComponent:bakName];
                    NSData *bakData = [NSData dataWithContentsOfURL:bakURL];
                    if (!bakData || ![bakData writeToFile:targetPath options:NSDataWritingAtomic error:error]) {
                        return NO;
                    }
                } else if ([self.fm fileExistsAtPath:targetPath]) {
                    [self.fm removeItemAtURL:targetURL error:nil];
                }
            }

            journal[@"status"] = @"restored";
            NSData *restoredBin = [NSPropertyListSerialization dataWithPropertyList:journal
                                                                             format:NSPropertyListBinaryFormat_v1_0
                                                                            options:0
                                                                              error:nil];
            [restoredBin writeToURL:journalURL atomically:YES];
        }
        return YES;
    }
}

- (BOOL)deletePatchWithPackageID:(NSString *)packageID error:(NSError **)error {
    if ([self isProjectApplied:packageID]) {
        if (error) *error = WQPatchErr(11, @"Desactiva el parche antes de eliminarlo.");
        return NO;
    }
    NSMutableArray<NSMutableDictionary *> *entries = [self loadIndex];
    NSUInteger idx = [entries indexOfObjectPassingTest:^BOOL(NSDictionary *obj, NSUInteger i, BOOL *stop) {
        return [obj[@"packageID"] isEqualToString:packageID];
    }];
    if (idx != NSNotFound) {
        NSURL *fileURL = [self.packagesDir URLByAppendingPathComponent:entries[idx][@"filename"]];
        [self.fm removeItemAtURL:fileURL error:nil];
        [entries removeObjectAtIndex:idx];
        [self saveIndex:entries];
    }
    return YES;
}

#pragma mark - Descubrimiento de contenedores con WQLaunchServices y WQAccess

- (NSArray<NSString *> *)allApplicationContainerPaths {
    if (!wq_display_names_loaded()) {
        wq_load_display_names();
    }
    NSMutableOrderedSet<NSString *> *paths = [NSMutableOrderedSet orderedSet];
    for (NSString *path in wq_ls_container_paths(nil) ?: @[]) {
        if ([path hasPrefix:@"/private/var/mobile/Containers/Data/Application/"]) {
            [paths addObject:path];
        }
    }
    for (NSString *path in wq_enumerate(kWQAppContainersRoot, 0, nil, nil) ?: @[]) {
        [paths addObject:path];
    }
    return [paths array];
}

- (nullable NSString *)resolveBundleIDAtContainerPath:(NSString *)containerPath {
    if (containerPath.length == 0) return nil;
    NSString *bid = wq_bundle_id_for_container(containerPath);
    if (bid.length > 0) return bid;
    if (wq_grant(containerPath)) {
        bid = wq_container_label(containerPath);
        if (bid.length > 0) return bid;
    }
    return nil;
}

- (nullable NSString *)resolveContainerPathForBundleID:(NSString *)bundleID {
    if (bundleID.length == 0) return nil;
    if (!wq_display_names_loaded()) {
        wq_load_display_names();
    }
    NSString *home = [NSHomeDirectory() stringByResolvingSymlinksInPath];
    struct stat st;

    // 1. Buscar primero en la base de datos de LaunchServices
    for (NSString *path in wq_ls_container_paths(nil) ?: @[]) {
        if (![path hasPrefix:@"/private/var/mobile/Containers/Data/Application/"]) continue;
        if (![wq_bundle_id_for_container(path) isEqualToString:bundleID]) continue;
        if ([[path stringByResolvingSymlinksInPath] isEqualToString:home]) continue;
        if (wq_grant(path) && wq_stat(path, &st) && S_ISDIR(st.st_mode)) {
            return WQCanonicalPath(path);
        }
    }

    // 2. Respaldo en disco usando wq_enumerate y wq_container_label
    for (NSString *path in wq_enumerate(kWQAppContainersRoot, 0, nil, nil) ?: @[]) {
        if ([[path stringByResolvingSymlinksInPath] isEqualToString:home]) continue;
        if (!(wq_grant(path) && wq_stat(path, &st) && S_ISDIR(st.st_mode))) continue;
        if ([wq_container_label(path) isEqualToString:bundleID]) {
            return WQCanonicalPath(path);
        }
    }
    return nil;
}

- (NSArray<NSString *> *)installedAppBundleIdentifiers {
    NSMutableSet<NSString *> *bids = [NSMutableSet set];
    for (NSString *full in [self allApplicationContainerPaths]) {
        NSString *bid = [self resolveBundleIDAtContainerPath:full];
        if (bid.length > 0) [bids addObject:bid];
    }
    return [[bids allObjects] sortedArrayUsingSelector:@selector(localizedCaseInsensitiveCompare:)];
}
@end

#pragma mark - Pantalla de Detalle (Contenido del .3105)

@interface WQPatchDetailViewController : UITableViewController
@property (nonatomic, strong) WQPatchItem *patch;
@property (nonatomic, strong) NSArray<WQPatchRuleItem *> *rules;
@end

@implementation WQPatchDetailViewController

- (instancetype)initWithPatch:(WQPatchItem *)patch rules:(NSArray<WQPatchRuleItem *> *)rules {
    self = [super initWithStyle:UITableViewStyleInsetGrouped];
    if (self) {
        _patch = patch;
        _rules = rules;
        self.title = patch.name;
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemAction
                             target:self
                             action:@selector(sharePatch)];
}

- (void)sharePatch {
    UIActivityViewController *vc = [[UIActivityViewController alloc] initWithActivityItems:@[self.patch.fileURL]
                                                                     applicationActivities:nil];
    [self presentViewController:vc animated:YES completion:nil];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return 2; }

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    return section == 0 ? @"Información del paquete" : @"Contenido del parche (.3105)";
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if (section == 0) return 3;
    return self.rules.count > 0 ? self.rules.count : 1;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    cell.selectionStyle = UITableViewCellSelectionStyleNone;

    if (indexPath.section == 0) {
        if (indexPath.row == 0) {
            cell.textLabel.text = @"Autor";
            cell.detailTextLabel.text = self.patch.author.length > 0 ? self.patch.author : @"Sin autor";
        } else if (indexPath.row == 1) {
            cell.textLabel.text = @"App destino";
            cell.detailTextLabel.text = self.patch.bundleIdentifiers.count > 0
                ? [self.patch.bundleIdentifiers componentsJoinedByString:@", "]
                : @"Desconocido";
        } else {
            cell.textLabel.text = @"Esquema y seguridad";
            cell.detailTextLabel.text = [NSString stringWithFormat:@"v%ld · %@%@",
                                         (long)self.patch.schemaVersion,
                                         self.patch.isPasswordProtected ? @"Con contraseña" : @"Público",
                                         self.patch.isPrivate ? @" · Privado" : @""];
        }
        return cell;
    }

    if (self.rules.count == 0) {
        cell.textLabel.text = self.patch.isPrivate
            ? @"Contenido oculto (parche privado)"
            : @"No hay archivos en este parche";
        cell.textLabel.textColor = [UIColor secondaryLabelColor];
        return cell;
    }

    WQPatchRuleItem *rule = self.rules[indexPath.row];
    NSString *sizeStr = [NSByteCountFormatter stringFromByteCount:rule.byteCount
                                                       countStyle:NSByteCountFormatterCountStyleFile];
    cell.textLabel.text = rule.relativePath;
    cell.textLabel.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightMedium];
    cell.detailTextLabel.text = [NSString stringWithFormat:@"%@ → %@ (%@)",
                                 rule.bundleID, rule.replacementFilename, sizeStr];
    return cell;
}

@end

#pragma mark - Pantalla para Crear un Parche .3105

static NSArray<NSDictionary *> *WQPatchPresets(void);

@interface WQCreatePatchViewController : UITableViewController <UIDocumentPickerDelegate, WQPatchRoutePickerDelegate>
@property (nonatomic, copy, nullable) void (^onCreated)(NSURL * _Nullable dmURL);
@property (nonatomic) BOOL createAsDM;   // NO: .3105 | YES: .dm (/DMPATCH)
@property (nonatomic) BOOL twoRules;     // YES: formulario de 2 reglas
@property (nonatomic, strong) NSMutableArray<UITextField *> *bundleFields;
@property (nonatomic, strong) NSMutableArray<UITextField *> *relPathFields;
@property (nonatomic, strong) NSMutableArray<NSURL *> *fileURLs;   // NSNull cuando no se ha elegido
@property (nonatomic) NSUInteger pickingIndex;
@property (nonatomic) NSUInteger routingIndex;   // regla a la que va la ruta de "Buscar ruta"
@property (nonatomic, strong) UITextField *nameField;
@property (nonatomic, strong) UITextField *authorField;
@property (nonatomic, strong) UITextField *bundleField;
@property (nonatomic, strong) UITextField *relPathField;
@property (nonatomic, strong) UITextField *passwordField;
@property (nonatomic, strong) UISwitch *privateSwitch;
@property (nonatomic, strong, nullable) NSURL *selectedFileURL;
@end

@implementation WQCreatePatchViewController

- (instancetype)init {
    return [super initWithStyle:UITableViewStyleInsetGrouped];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = [NSString stringWithFormat:@"Crear parche%@%@", self.createAsDM ? @" .dm" : @" .3105", self.twoRules ? @" (2 reglas)" : @""];
    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemCancel target:self action:@selector(cancelTapped)];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithTitle:@"Crear" style:UIBarButtonItemStyleDone target:self action:@selector(createTapped)];

    self.nameField = [self fieldWithPlaceholder:@"Nombre del parche"];
    self.authorField = [self fieldWithPlaceholder:@"Autor (opcional)"];
    self.bundleField = [self fieldWithPlaceholder:@"com.dts.freefiremax"];
    self.bundleField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.bundleField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.relPathField = [self fieldWithPlaceholder:@"Documents/archivo.dat"];
    self.relPathField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.relPathField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.passwordField = [self fieldWithPlaceholder:@"Contraseña (opcional)"];
    self.passwordField.secureTextEntry = YES;
    self.privateSwitch = [[UISwitch alloc] init];

    if (self.twoRules) {
        self.bundleFields = [NSMutableArray new];
        self.relPathFields = [NSMutableArray new];
        self.fileURLs = [NSMutableArray new];
        for (NSUInteger i = 0; i < 2; i++) {
            UITextField *bf = [self fieldWithPlaceholder:@"com.dts.freefireth"];
            bf.autocapitalizationType = UITextAutocapitalizationTypeNone;
            bf.autocorrectionType = UITextAutocorrectionTypeNo;
            UITextField *pf = [self fieldWithPlaceholder:@"Documents/archivo.dat"];
            pf.autocapitalizationType = UITextAutocapitalizationTypeNone;
            pf.autocorrectionType = UITextAutocorrectionTypeNo;
            [self.bundleFields addObject:bf];
            [self.relPathFields addObject:pf];
            [self.fileURLs addObject:(id)NSNull.new];
        }
    }
}

- (UITextField *)fieldWithPlaceholder:(NSString *)ph {
    UITextField *tf = [[UITextField alloc] initWithFrame:CGRectMake(0, 0, 210, 34)];
    tf.placeholder = ph;
    tf.textAlignment = NSTextAlignmentRight;
    tf.clearButtonMode = UITextFieldViewModeWhileEditing;
    return tf;
}

- (void)cancelTapped { [self dismissViewControllerAnimated:YES completion:nil]; }

- (void)createTwoRulesTapped {
    NSMutableArray *rules = [NSMutableArray new];
    for (NSUInteger i = 0; i < 2; i++) {
        NSURL *f = [self.fileURLs[i] isKindOfClass:[NSURL class]] ? self.fileURLs[i] : nil;
        if (!self.nameField.text.length || !self.bundleFields[i].text.length || !self.relPathFields[i].text.length || !f) {
            [self alert:@"Faltan datos" msg:@"Completa nombre, Bundle ID, ruta y archivo de las dos reglas."];
            return;
        }
        [rules addObject:@{@"bundleID": self.bundleFields[i].text,
                           @"relativePath": self.relPathFields[i].text,
                           @"replacementFileURL": f}];
    }
    NSError *err = nil;
    if (self.createAsDM) {
        NSURL *dmURL = [[WQPatchManager sharedManager] createDMPatchWithName:self.nameField.text
                                                                      author:self.authorField.text ?: @""
                                                                    password:self.passwordField.text
                                                                   isPrivate:self.privateSwitch.isOn
                                                                       rules:rules
                                                                     error:&err];
        if (!dmURL) {
            [self alert:@"Error" msg:err.localizedDescription ?: @"No se pudo crear el archivo .dm"];
            return;
        }
        void (^done)(NSURL *) = self.onCreated;
        [self dismissViewControllerAnimated:YES completion:^{
            if (done) done(dmURL);
        }];
        return;
    }
    WQPatchItem *item = [[WQPatchManager sharedManager] createPatchWithName:self.nameField.text
                                                                     author:self.authorField.text ?: @""
                                                                   password:self.passwordField.text
                                                                  isPrivate:self.privateSwitch.isOn
                                                                      rules:rules
                                                                    error:&err];
    if (!item) {
        [self alert:@"Error" msg:err.localizedDescription ?: @"No se pudo crear el archivo .3105"];
        return;
    }
    if (self.onCreated) self.onCreated(nil);
    [self dismissViewControllerAnimated:YES completion:nil];
}

- (void)createTapped {
    if (self.twoRules) { [self createTwoRulesTapped]; return; }
    if (self.nameField.text.length == 0 || self.bundleField.text.length == 0 ||
        self.relPathField.text.length == 0 || !self.selectedFileURL) {
        [self alert:@"Faltan datos" msg:@"Completa nombre, Bundle ID, ruta relativa y selecciona el archivo nuevo."];
        return;
    }
    NSError *err = nil;
    if (self.createAsDM) {
        NSURL *dmURL = [[WQPatchManager sharedManager] createDMPatchWithName:self.nameField.text
                                                                      author:self.authorField.text ?: @""
                                                                    password:self.passwordField.text
                                                                   isPrivate:self.privateSwitch.isOn
                                                                    bundleID:self.bundleField.text
                                                              relativePath:self.relPathField.text
                                                        replacementFileURL:self.selectedFileURL
                                                                     error:&err];
        if (!dmURL) {
            [self alert:@"Error" msg:err.localizedDescription ?: @"No se pudo crear el archivo .dm"];
            return;
        }
        void (^done)(NSURL *) = self.onCreated;
        [self dismissViewControllerAnimated:YES completion:^{
            if (done) done(dmURL);
        }];
        return;
    }
    WQPatchItem *item = [[WQPatchManager sharedManager] createPatchWithName:self.nameField.text
                                                                     author:self.authorField.text ?: @""
                                                                   password:self.passwordField.text
                                                                  isPrivate:self.privateSwitch.isOn
                                                                   bundleID:self.bundleField.text
                                                               relativePath:self.relPathField.text
                                                         replacementFileURL:self.selectedFileURL
                                                                      error:&err];
    if (!item) {
        [self alert:@"Error" msg:err.localizedDescription ?: @"No se pudo crear el archivo .3105"];
        return;
    }
    if (self.onCreated) self.onCreated(nil);
    [self dismissViewControllerAnimated:YES completion:nil];
}

- (void)alert:(NSString *)title msg:(NSString *)msg {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:title message:msg preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:a animated:YES completion:nil];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return 4; }

// Una regla: 0 = rutas predefinidas, 1 = información, 2 = destino y archivo,
// 3 = seguridad. Dos reglas: 0 = información, 1 y 2 = cada regla, 3 = seguridad.
- (BOOL)isRuleSection:(NSInteger)section {
    return self.twoRules ? (section == 1 || section == 2) : section == 2;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    if (self.twoRules) {
        if (section == 0) return @"Información";
        if (section == 3) return @"Seguridad";
        return [NSString stringWithFormat:@"Regla %ld", (long)section];
    }
    switch (section) {
        case 0: return @"Rutas predefinidas";
        case 1: return @"Información";
        case 2: return @"Destino y archivo";
        default: return @"Seguridad";
    }
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if (self.twoRules) return [self isRuleSection:section] ? 5 : 2;   // Ruta predefinida, Buscar ruta, Bundle ID, Ruta, Archivo
    if (section == 0) return (NSInteger)WQPatchPresets().count;
    if (section == 2) return 4;                                       // Buscar ruta, Bundle ID, Ruta, Archivo
    return 2;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    NSInteger section = indexPath.section;

    // Rutas predefinidas (una regla): igual que en Editar parche.
    if (!self.twoRules && section == 0) {
        NSDictionary *preset = WQPatchPresets()[(NSUInteger)indexPath.row];
        UIListContentConfiguration *pc = [UIListContentConfiguration subtitleCellConfiguration];
        pc.text = preset[@"title"];
        pc.secondaryText = preset[@"bundleID"];
        pc.image = [UIImage systemImageNamed:preset[@"symbol"]];
        pc.imageProperties.tintColor = UIColor.systemBlueColor;
        cell.contentConfiguration = pc;
        BOOL selected = [self.bundleField.text isEqualToString:preset[@"bundleID"]]
                     && [self.relPathField.text isEqualToString:preset[@"path"]];
        cell.accessoryType = selected ? UITableViewCellAccessoryCheckmark : UITableViewCellAccessoryNone;
        cell.selectionStyle = UITableViewCellSelectionStyleDefault;
        return cell;
    }

    if (![self isRuleSection:section]) {
        if (section == 3) {
            if (indexPath.row == 0) {
                cell.textLabel.text = @"Contraseña";
                cell.accessoryView = self.passwordField;
            } else {
                cell.textLabel.text = @"Parche privado (oculta reglas)";
                cell.accessoryView = self.privateSwitch;
            }
        } else {
            cell.textLabel.text = indexPath.row == 0 ? @"Nombre" : @"Autor";
            cell.accessoryView = indexPath.row == 0 ? self.nameField : self.authorField;
        }
        return cell;
    }

    // Una regla (formulario). Filas: 0 Ruta predefinida (solo 2 reglas), 1 Buscar ruta,
    // 2 Bundle ID, 3 Ruta relativa, 4 Archivo. Con una regla no hay la fila 0.
    NSUInteger ri = self.twoRules ? (NSUInteger)section - 1 : 0;
    NSInteger row = self.twoRules ? indexPath.row : indexPath.row + 1;
    UITextField *bundleTF = self.twoRules ? self.bundleFields[ri] : self.bundleField;
    UITextField *pathTF = self.twoRules ? self.relPathFields[ri] : self.relPathField;
    NSURL *file = self.twoRules ? ([self.fileURLs[ri] isKindOfClass:[NSURL class]] ? self.fileURLs[ri] : nil)
                                : self.selectedFileURL;
    switch (row) {
        case 0:
            cell.textLabel.text = @"Ruta predefinida";
            cell.textLabel.textColor = self.view.tintColor;
            cell.imageView.image = [UIImage systemImageNamed:@"list.bullet"];
            cell.selectionStyle = UITableViewCellSelectionStyleDefault;
            break;
        case 1:
            cell.textLabel.text = @"Buscar ruta";
            cell.textLabel.textColor = self.view.tintColor;
            cell.imageView.image = [UIImage systemImageNamed:@"magnifyingglass"];
            cell.selectionStyle = UITableViewCellSelectionStyleDefault;
            break;
        case 2:
            cell.textLabel.text = @"Bundle ID";
            cell.accessoryView = bundleTF;
            break;
        case 3:
            cell.textLabel.text = @"Ruta relativa";
            cell.accessoryView = pathTF;
            break;
        default: {
            // Igual que la fila "Archivo" de Editar parche.
            UIListContentConfiguration *c = [UIListContentConfiguration subtitleCellConfiguration];
            c.text = @"Archivo";
            c.secondaryText = file ? file.lastPathComponent : @"Elegir...";
            c.image = [UIImage systemImageNamed:@"doc.fill"];
            c.imageProperties.tintColor = UIColor.systemBlueColor;
            cell.contentConfiguration = c;
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            cell.selectionStyle = UITableViewCellSelectionStyleDefault;
            break;
        }
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    NSInteger section = indexPath.section;
    if (!self.twoRules && section == 0) {
        [self applyPreset:WQPatchPresets()[(NSUInteger)indexPath.row]];
        return;
    }
    if (![self isRuleSection:section]) return;
    NSUInteger ri = self.twoRules ? (NSUInteger)section - 1 : 0;
    NSInteger row = self.twoRules ? indexPath.row : indexPath.row + 1;
    if (row == 0) [self choosePresetForIndex:ri fromIndexPath:indexPath];
    else if (row == 1) [self browseRouteForIndex:ri];
    else if (row == 4) [self pickFileAtIndex:ri];
}

// Rellena bundle ID y ruta de una ruta predefinida (y el nombre si está vacío).
- (void)applyPreset:(NSDictionary *)preset {
    self.bundleField.text = preset[@"bundleID"];
    self.relPathField.text = preset[@"path"];
    if (!self.nameField.text.length) self.nameField.text = preset[@"title"];
    [self.view endEditing:YES];
    [self.tableView reloadSections:[NSIndexSet indexSetWithIndex:0] withRowAnimation:UITableViewRowAnimationNone];
}

// Dos reglas: las rutas predefinidas salen en una hoja y rellenan esa regla.
- (void)choosePresetForIndex:(NSUInteger)index fromIndexPath:(NSIndexPath *)indexPath {
    [self.view endEditing:YES];
    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:@"Rutas predefinidas" message:nil
                                                            preferredStyle:UIAlertControllerStyleActionSheet];
    __weak typeof(self) weakSelf = self;
    for (NSDictionary *preset in WQPatchPresets()) {
        [sheet addAction:[UIAlertAction actionWithTitle:preset[@"title"] style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
            (void)a;
            typeof(self) me = weakSelf;
            if (!me) return;
            me.bundleFields[index].text = preset[@"bundleID"];
            me.relPathFields[index].text = preset[@"path"];
            [me.tableView reloadData];
        }]];
    }
    [sheet addAction:[UIAlertAction actionWithTitle:@"Cancelar" style:UIAlertActionStyleCancel handler:nil]];
    UIView *anchor = [self.tableView cellForRowAtIndexPath:indexPath] ?: self.view;
    sheet.popoverPresentationController.sourceView = anchor;
    sheet.popoverPresentationController.sourceRect = anchor.bounds;
    [self presentViewController:sheet animated:YES completion:nil];
}

// "Buscar ruta": abre la lista de apps (App Data); entras a la app, buscas el
// archivo que vas a parchear y lo tocas. Eso rellena Bundle ID y Ruta relativa
// (de la regla indicada); luego solo falta elegir el archivo nuevo.
- (void)browseRouteForIndex:(NSUInteger)index {
    self.routingIndex = index;
    [self.view endEditing:YES];
    WQDirViewController *dir = [[WQDirViewController alloc]
        initWithPath:@"/private/var/mobile/Containers/Data/Application" title:@"Apps"];
    dir.patchRoutePickerDelegate = self;
    dir.navigationItem.prompt = @"Busca la app y toca el archivo que vas a parchear";
    [self.navigationController pushViewController:dir animated:YES];
}

- (void)patchRoutePickerDidSelectPath:(NSString *)relativePath bundleID:(NSString *)bundleID {
    NSUInteger i = self.routingIndex;
    UITextField *bundleTF = self.twoRules ? self.bundleFields[i] : self.bundleField;
    UITextField *pathTF = self.twoRules ? self.relPathFields[i] : self.relPathField;
    pathTF.text = relativePath;
    if (bundleID.length) bundleTF.text = bundleID;
    [self.navigationController popToViewController:self animated:YES];
    [self.tableView reloadData];
}

- (void)pickFileAtIndex:(NSUInteger)index {
    self.pickingIndex = index;
    [self.view endEditing:YES];
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc]
        initForOpeningContentTypes:@[UTTypeData]
                            asCopy:YES];
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    (void)controller;
    if (!urls.firstObject) return;
    if (self.twoRules) {
        self.fileURLs[self.pickingIndex] = urls.firstObject;
        [self.tableView reloadRowsAtIndexPaths:@[[NSIndexPath indexPathForRow:4 inSection:(NSInteger)self.pickingIndex + 1]] withRowAnimation:UITableViewRowAnimationNone];
        return;
    }
    self.selectedFileURL = urls.firstObject;
    [self.tableView reloadRowsAtIndexPaths:@[[NSIndexPath indexPathForRow:3 inSection:2]] withRowAnimation:UITableViewRowAnimationNone];
}

@end

#pragma mark - Helpers visuales (iOS 15 - iOS 27.3 Glass / Normal)

static BOOL WQUseGlassStyle(void) {
    if (@available(iOS 26.0, *)) {
        return wq_prism_enabled();
    }
    return NO;
}

static void WQApplyScreenBackground(UITableViewController *vc) {
    if (WQUseGlassStyle()) {
        wq_prism_install_background(vc);
        vc.tableView.backgroundColor = [UIColor clearColor];
    } else {
        vc.tableView.backgroundColor = [UIColor systemGroupedBackgroundColor];
    }
}

static void WQStyleCardContainer(UIView *card, CGFloat radius) {
    card.layer.cornerRadius = radius;
    card.clipsToBounds = YES;
    if (WQUseGlassStyle()) {
        card.backgroundColor = [[UIColor whiteColor] colorWithAlphaComponent:0.55];
        card.layer.borderWidth = 0.8;
        card.layer.borderColor = [[UIColor whiteColor] colorWithAlphaComponent:0.75].CGColor;
        UIVisualEffectView *blur = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemUltraThinMaterial]];
        blur.frame = card.bounds;
        blur.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        blur.userInteractionEnabled = NO;
        [card insertSubview:blur atIndex:0];
    } else if (dm_glass_enabled()) {
        // Modo clásico con vidrio, como las tarjetas del inicio de DMFILES.
        card.backgroundColor = [UIColor clearColor];
        card.layer.borderWidth = 0.5;
        card.layer.borderColor = [[UIColor whiteColor] colorWithAlphaComponent:0.28].CGColor;
        UIVisualEffectView *blur = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemThinMaterial]];
        blur.frame = card.bounds;
        blur.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        blur.userInteractionEnabled = NO;
        [card insertSubview:blur atIndex:0];
    } else {
        card.backgroundColor = [UIColor secondarySystemGroupedBackgroundColor];
        card.layer.borderWidth = 0.0;
    }
}

#pragma mark - Editar parche (pantalla completa, estilo DMFILES)

// La pantalla de editar un parche .3105 con el mismo aspecto que el
// formulario de parches de DMFILES: rutas predefinidas arriba, nombre,
// autor, bundle ID, ruta (con "Buscar ruta") y archivo; la X cierra y
// Guardar es la pastilla azul de la esquina superior derecha.

@interface WQPatchManager (WQRoutePicker)
- (nullable NSString *)resolveContainerPathForBundleID:(NSString *)bundleID;
@end

static NSArray<NSDictionary *> *WQPatchPresets(void)
{
    static NSArray<NSDictionary *> *presets;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        presets = @[
            @{@"title": @"SHADER FF NORMAL", @"symbol": @"cpu", @"bundleID": @"com.dts.freefireth",
              @"path": @"Documents/contentcache/Optional/ios/gameassetbundles/shaders.BMhRmCsrcU9ZiRDgeggTMr1deoc~3D"},
            @{@"title": @"AVATAR FF NORMAL", @"symbol": @"person.crop.square", @"bundleID": @"com.dts.freefireth",
              @"path": @"Documents/contentcache/Compulsory/ios/gameassetbundles/avatar/assetindexer.dPZCmLmuumo4oaLW5H6oNbHz1EI~3D"},
            @{@"title": @"SHADER FF MAX", @"symbol": @"cpu", @"bundleID": @"com.dts.freefiremax",
              @"path": @"Documents/contentcache/Optional/ios/gameassetbundles/shaders.LJHS8Eq~2BbINXb70pCKJXKATCqWI~3D"},
            @{@"title": @"AVATAR FF MAX", @"symbol": @"person.crop.square", @"bundleID": @"com.dts.freefiremax",
              @"path": @"Documents/contentcache/Compulsory/ios/gameassetbundles/avatar/assetindexer.JV5ox4JAgWmTes~2BQunuAmJqR5S8~3D"},
        ];
    });
    return presets;
}

typedef NS_ENUM(NSInteger, WQPatchEditRow) {
    WQPatchEditRowName = 0,
    WQPatchEditRowAuthor,
    WQPatchEditRowBundleID,   // solo con una regla
    WQPatchEditRowTargetPath, // solo con una regla
    WQPatchEditRowFile,       // solo con una regla
    WQPatchEditRowCount
};

@interface WQPatchEditViewController : UITableViewController <WQPatchRoutePickerDelegate, UIDocumentPickerDelegate>
@property (nonatomic, strong) WQPatchItem *patch;
@property (nonatomic, strong) NSArray<WQPatchRuleItem *> *rules;
@property (nonatomic, strong, nullable) WQPatchRuleItem *rule;   // == rules.firstObject cuando hay 1 regla
@property (nonatomic, strong) NSMutableDictionary<NSString *, NSURL *> *pickedFiles;   // id de regla -> archivo nuevo
@property (nonatomic, copy, nullable) NSString *pickingRuleID;
@property (nonatomic, copy, nullable) void (^onSaved)(void);
@property (nonatomic, strong) UITextField *nameField;
@property (nonatomic, strong) UITextField *authorField;
@property (nonatomic, strong) UITextField *bundleField;
@property (nonatomic, strong) UITextField *relPathField;
@end

@implementation WQPatchEditViewController

- (instancetype)initWithPatch:(WQPatchItem *)patch rules:(NSArray<WQPatchRuleItem *> *)rules
{
    if ((self = [super initWithStyle:UITableViewStyleInsetGrouped])) {
        _patch = patch;
        _rules = rules ?: @[];
        _rule = _rules.count == 1 ? _rules.firstObject : nil;
        _pickedFiles = [NSMutableDictionary new];
    }
    return self;
}

- (BOOL)singleRule { return self.rules.count == 1; }

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.title = @"Editar parche";
    WQApplyScreenBackground(self);

    // X circular arriba a la izquierda, Guardar (pastilla azul) arriba a la derecha.
    UIButton *closeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [closeBtn setImage:[UIImage systemImageNamed:@"xmark"] forState:UIControlStateNormal];
    closeBtn.tintColor = UIColor.labelColor;
    closeBtn.backgroundColor = [UIColor.whiteColor colorWithAlphaComponent:0.55];
    closeBtn.layer.cornerRadius = 17;
    closeBtn.layer.borderWidth = 0.5;
    closeBtn.layer.borderColor = [UIColor.whiteColor colorWithAlphaComponent:0.6].CGColor;
    closeBtn.frame = CGRectMake(0, 0, 34, 34);
    [closeBtn addTarget:self action:@selector(cancelTapped) forControlEvents:UIControlEventTouchUpInside];
    closeBtn.accessibilityLabel = @"Cancelar";
    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc] initWithCustomView:closeBtn];

    UIButtonConfiguration *saveCfg = [UIButtonConfiguration filledButtonConfiguration];
    saveCfg.title = @"Guardar";
    saveCfg.cornerStyle = UIButtonConfigurationCornerStyleCapsule;
    saveCfg.background.backgroundColor = UIColor.systemBlueColor;
    saveCfg.contentInsets = NSDirectionalEdgeInsetsMake(7, 18, 7, 18);
    __weak typeof(self) weakSelf = self;
    UIButton *saveBtn = [UIButton buttonWithConfiguration:saveCfg primaryAction:[UIAction actionWithHandler:^(__kindof UIAction *a) {
        (void)a;
        [weakSelf saveTapped];
    }]];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithCustomView:saveBtn];

    self.nameField = [self fieldWithPlaceholder:@"Nombre del parche" text:self.patch.name];
    self.authorField = [self fieldWithPlaceholder:@"Autor (opcional)" text:self.patch.author];
    self.bundleField = [self fieldWithPlaceholder:@"com.dts.freefireth" text:self.rule.bundleID];
    self.bundleField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.bundleField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.relPathField = [self fieldWithPlaceholder:@"Documents/…/archivo.bundle" text:self.rule.relativePath];
    self.relPathField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.relPathField.autocorrectionType = UITextAutocorrectionTypeNo;
}

- (UITextField *)fieldWithPlaceholder:(NSString *)placeholder text:(nullable NSString *)text
{
    UITextField *tf = [[UITextField alloc] initWithFrame:CGRectMake(0, 0, 200, 34)];
    tf.placeholder = placeholder;
    tf.text = text;
    tf.clearButtonMode = UITextFieldViewModeWhileEditing;
    tf.textAlignment = NSTextAlignmentRight;
    tf.font = [UIFont systemFontOfSize:17];
    return tf;
}

- (void)cancelTapped { [self dismissViewControllerAnimated:YES completion:nil]; }

- (void)alert:(NSString *)title msg:(NSString *)msg {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:title message:msg preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:a animated:YES completion:nil];
}

// ---- Tabla: 0 = rutas predefinidas (solo una regla), 1 = el formulario ----

// Una regla: 0 = rutas predefinidas, 1 = formulario. Varias reglas:
// 0 = Nombre/Autor, 1..n = una sección por regla (su archivo se puede cambiar).
- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView
{
    return self.singleRule ? 2 : 1 + (NSInteger)self.rules.count;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
    if (self.singleRule && section == 0) return (NSInteger)WQPatchPresets().count;
    if (self.singleRule) return (NSInteger)WQPatchEditRowCount;
    return section == 0 ? 2 : 3;   // Archivo, Bundle ID, Ruta destino (info)
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
    if (self.singleRule && section == 0) return @"Rutas predefinidas";
    if (!self.singleRule && section > 0) return [NSString stringWithFormat:@"Regla %ld", (long)section];
    return nil;
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
    if (self.singleRule && section == 0) return nil;
    if (!self.singleRule) {
        return section == 0 ? @"Este parche tiene varias reglas: el destino de cada una no se cambia, pero sí puedes cambiar el archivo de cada regla tocándolo."
                             : nil;
    }
    return @"La ruta destino debe empezar con Documents/, Library/ o tmp/. "
            "El archivo se copiará con el nombre del último componente de esa ruta.";
}

- (UITableViewCell *)tableView:(UITableView *)tableView
         cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];

    if (self.singleRule && indexPath.section == 0) {
        NSDictionary *preset = WQPatchPresets()[(NSUInteger)indexPath.row];
        UIListContentConfiguration *pc = [UIListContentConfiguration subtitleCellConfiguration];
        pc.text = preset[@"title"];
        pc.secondaryText = preset[@"bundleID"];
        pc.image = [UIImage systemImageNamed:preset[@"symbol"]];
        pc.imageProperties.tintColor = UIColor.systemBlueColor;
        cell.contentConfiguration = pc;
        BOOL selected = [self.bundleField.text isEqualToString:preset[@"bundleID"]]
                     && [self.relPathField.text isEqualToString:preset[@"path"]];
        cell.accessoryType = selected ? UITableViewCellAccessoryCheckmark : UITableViewCellAccessoryNone;
        return cell;
    }

    if (!self.singleRule && indexPath.section > 0) {
        WQPatchRuleItem *rule = self.rules[(NSUInteger)indexPath.section - 1];
        if (indexPath.row == 0) {
            UIListContentConfiguration *c = [UIListContentConfiguration subtitleCellConfiguration];
            c.text = @"Archivo";
            NSURL *picked = rule.ruleID.length ? self.pickedFiles[rule.ruleID] : nil;
            c.secondaryText = picked ? picked.lastPathComponent
                                     : (rule.replacementFilename.length ? rule.replacementFilename : @"-");
            c.image = [UIImage systemImageNamed:@"doc.fill"];
            c.imageProperties.tintColor = UIColor.systemBlueColor;
            cell.contentConfiguration = c;
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            return cell;
        }
        UIListContentConfiguration *c = [UIListContentConfiguration valueCellConfiguration];
        c.text = indexPath.row == 1 ? @"Bundle ID" : @"Ruta destino";
        c.secondaryText = indexPath.row == 1 ? rule.bundleID : rule.relativePath;
        cell.contentConfiguration = c;
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        return cell;
    }

    WQPatchEditRow row = self.singleRule ? (WQPatchEditRow)indexPath.row
                                         : (indexPath.row == 0 ? WQPatchEditRowName : WQPatchEditRowAuthor);
    switch (row) {
        case WQPatchEditRowName: {
            UIListContentConfiguration *c = cell.defaultContentConfiguration;
            c.text = @"Nombre";
            cell.contentConfiguration = c;
            cell.accessoryView = self.nameField;
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            break;
        }
        case WQPatchEditRowAuthor: {
            UIListContentConfiguration *c = cell.defaultContentConfiguration;
            c.text = @"Autor";
            cell.contentConfiguration = c;
            cell.accessoryView = self.authorField;
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            break;
        }
        case WQPatchEditRowBundleID: {
            UIListContentConfiguration *c = cell.defaultContentConfiguration;
            c.text = @"Bundle ID";
            cell.contentConfiguration = c;
            cell.accessoryView = self.bundleField;
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            break;
        }
        case WQPatchEditRowTargetPath: {
            self.relPathField.font = [UIFont systemFontOfSize:14];
            self.relPathField.textColor = UIColor.secondaryLabelColor;
            self.relPathField.textAlignment = NSTextAlignmentLeft;
            UIButton *browseBtn = [UIButton buttonWithType:UIButtonTypeSystem];
            [browseBtn setTitle:@"Buscar ruta" forState:UIControlStateNormal];
            browseBtn.titleLabel.font = [UIFont systemFontOfSize:14];
            [browseBtn addTarget:self action:@selector(browseRoute) forControlEvents:UIControlEventTouchUpInside];
            [browseBtn sizeToFit];
            cell.accessoryView = browseBtn;
            UILabel *lbl = [[UILabel alloc] init];
            lbl.text = @"Ruta destino";
            lbl.font = [UIFont systemFontOfSize:17];
            lbl.translatesAutoresizingMaskIntoConstraints = NO;
            self.relPathField.translatesAutoresizingMaskIntoConstraints = NO;
            [cell.contentView addSubview:lbl];
            [cell.contentView addSubview:self.relPathField];
            [NSLayoutConstraint activateConstraints:@[
                [lbl.leadingAnchor constraintEqualToAnchor:cell.contentView.layoutMarginsGuide.leadingAnchor],
                [lbl.centerYAnchor constraintEqualToAnchor:cell.contentView.centerYAnchor],
                [self.relPathField.leadingAnchor constraintEqualToAnchor:lbl.trailingAnchor constant:8],
                [self.relPathField.trailingAnchor constraintEqualToAnchor:cell.contentView.layoutMarginsGuide.trailingAnchor],
                [self.relPathField.centerYAnchor constraintEqualToAnchor:cell.contentView.centerYAnchor],
            ]];
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            break;
        }
        case WQPatchEditRowFile: {
            UIListContentConfiguration *c = [UIListContentConfiguration subtitleCellConfiguration];
            c.text = @"Archivo";
            NSURL *picked = self.rule.ruleID.length ? self.pickedFiles[self.rule.ruleID] : nil;
            c.secondaryText = picked ? picked.lastPathComponent
                                     : (self.rule.replacementFilename.length ? self.rule.replacementFilename : @"-");
            c.image = [UIImage systemImageNamed:@"doc.fill"];
            c.imageProperties.tintColor = UIColor.systemBlueColor;
            cell.contentConfiguration = c;
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            break;
        }
        case WQPatchEditRowCount: break;
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath
{
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (self.singleRule && indexPath.section == 0) {
        [self applyPreset:WQPatchPresets()[(NSUInteger)indexPath.row]];
        return;
    }
    if (self.singleRule && indexPath.section == 1 && (WQPatchEditRow)indexPath.row == WQPatchEditRowFile) {
        [self pickFileForRule:self.rule];
        return;
    }
    if (!self.singleRule && indexPath.section > 0 && indexPath.row == 0) {
        [self pickFileForRule:self.rules[(NSUInteger)indexPath.section - 1]];
    }
}

// Rellena bundle ID y ruta de una ruta predefinida (y el nombre si está vacío).
- (void)applyPreset:(NSDictionary *)preset
{
    self.bundleField.text = preset[@"bundleID"];
    self.relPathField.text = preset[@"path"];
    if (!self.nameField.text.length) self.nameField.text = preset[@"title"];
    [self.view endEditing:YES];
    [self.tableView reloadSections:[NSIndexSet indexSetWithIndex:0] withRowAnimation:UITableViewRowAnimationNone];
}

// ---- "Buscar ruta": abre la lista de apps y eliges el archivo destino ----

- (void)browseRoute
{
    // Va directo a la lista de apps (App Data): entras a la app y tocas el
    // archivo destino; eso rellena Bundle ID y ruta.
    [self.view endEditing:YES];
    WQDirViewController *dir = [[WQDirViewController alloc]
        initWithPath:@"/private/var/mobile/Containers/Data/Application" title:@"Apps"];
    dir.patchRoutePickerDelegate = self;
    dir.navigationItem.prompt = @"Busca la app y toca el archivo destino del parche";
    [self.navigationController pushViewController:dir animated:YES];
}

- (void)patchRoutePickerDidSelectPath:(NSString *)relativePath bundleID:(NSString *)bundleID
{
    self.relPathField.text = relativePath;
    if (bundleID.length) self.bundleField.text = bundleID;
    [self.navigationController popToViewController:self animated:YES];
    [self.tableView reloadData];
}

// ---- Cambiar el archivo de una regla ----

- (void)pickFileForRule:(WQPatchRuleItem *)rule {
    if (!rule.ruleID.length) return;
    self.pickingRuleID = rule.ruleID;
    [self.view endEditing:YES];
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc]
        initForOpeningContentTypes:@[UTTypeData]
                            asCopy:YES];
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    (void)controller;
    NSURL *url = urls.firstObject;
    if (url && self.pickingRuleID.length) {
        self.pickedFiles[self.pickingRuleID] = url;
        [self.tableView reloadData];
    }
    self.pickingRuleID = nil;
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    (void)controller;
    self.pickingRuleID = nil;
}

// ---- Guardar ----

- (void)saveTapped
{
    NSString *name = [self.nameField.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!name.length) {
        [self alert:@"Editar parche" msg:@"El nombre no puede estar vacío."];
        return;
    }
    self.navigationItem.rightBarButtonItem.enabled = NO;
    NSDictionary *replacements = self.pickedFiles.count ? [self.pickedFiles copy] : nil;
    NSError *saveErr = nil;
    BOOL ok = [[WQPatchManager sharedManager] updatePatchWithPackageID:self.patch.packageID
                                                                  name:name
                                                                author:self.authorField.text ?: @""
                                                              bundleID:self.singleRule ? self.bundleField.text : nil
                                                          relativePath:self.singleRule ? self.relPathField.text : nil
                                                              password:nil
                                        replacementFilesByRuleID:replacements
                                                                 error:&saveErr];
    self.navigationItem.rightBarButtonItem.enabled = YES;
    if (!ok) {
        [self alert:@"No se pudo guardar" msg:saveErr.localizedDescription ?: @"Error desconocido."];
        return;
    }
    if (self.onSaved) self.onSaved();
    [self dismissViewControllerAnimated:YES completion:nil];
}

@end

#pragma mark - Pantalla Principal: Sección "Parches"

@interface WQPatchesViewController () <UIDocumentPickerDelegate>
@property (nonatomic, strong) NSArray<WQPatchItem *> *patches;
@end

@implementation WQPatchesViewController

- (instancetype)init {
    // Plana: las tarjetas se dibujan a mano a lo ancho; en InsetGrouped la celda
    // ya viene con margen y la tarjeta se salía por la derecha (cortaba el interruptor).
    return [super initWithStyle:UITableViewStylePlain];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Patches";
    WQApplyScreenBackground(self);
    self.tableView.separatorStyle = UITableViewCellSeparatorStyleNone;

    __weak typeof(self) weakSelf = self;
    UIMenu *menu = [UIMenu menuWithTitle:@"" children:@[
        [UIAction actionWithTitle:@"Importar parche (.3105/.dm)"
                            image:[UIImage systemImageNamed:@"square.and.arrow.down"]
                       identifier:nil
                          handler:^(__kindof UIAction *action) {
            (void)action;
            NSMutableArray<UTType *> *types = [NSMutableArray arrayWithObjects:UTTypeData, UTTypeItem, UTTypePackage, nil];
            UTType *ext3105 = [UTType typeWithFilenameExtension:@"3105"];
            if (ext3105) [types addObject:ext3105];
            UTType *exported3105 = [UTType typeWithIdentifier:@"cz.kolbi.wqfiles.patch3105"];
            if (exported3105) [types addObject:exported3105];
            UTType *dmType = [UTType typeWithFilenameExtension:@"dm"];
            if (dmType) [types addObject:dmType];

            UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc]
                initForOpeningContentTypes:types
                                    asCopy:YES];
            picker.delegate = weakSelf;
            [weakSelf presentViewController:picker animated:YES completion:nil];
        }],
        [UIAction actionWithTitle:@"Crear parche (.3105)"
                            image:[UIImage systemImageNamed:@"plus.circle.fill"]
                       identifier:nil
                          handler:^(__kindof UIAction *action) {
            (void)action;
            WQCreatePatchViewController *creator = [[WQCreatePatchViewController alloc] init];
            creator.onCreated = ^(NSURL * _Nullable dmURL) { (void)dmURL; [weakSelf reloadPatches]; };
            UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:creator];
            [weakSelf presentViewController:nav animated:YES completion:nil];
        }],
        [UIAction actionWithTitle:@"Crear parche (.dm)"
                            image:[UIImage systemImageNamed:@"doc.fill"]
                       identifier:nil
                          handler:^(__kindof UIAction *action) {
            (void)action;
            WQCreatePatchViewController *creator = [[WQCreatePatchViewController alloc] init];
            creator.createAsDM = YES;
            creator.onCreated = ^(NSURL * _Nullable dmURL) {
                [weakSelf reloadPatches];
                if (dmURL) [weakSelf shareDMFile:dmURL fromView:weakSelf.view];
            };
            UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:creator];
            [weakSelf presentViewController:nav animated:YES completion:nil];
        }],
        [UIAction actionWithTitle:@"Crear parche de 2 reglas (.3105)"
                            image:[UIImage systemImageNamed:@"doc.on.doc.fill"]
                       identifier:nil
                          handler:^(__kindof UIAction *action) {
            (void)action;
            WQCreatePatchViewController *creator = [[WQCreatePatchViewController alloc] init];
            creator.twoRules = YES;
            creator.onCreated = ^(NSURL * _Nullable dmURL) { (void)dmURL; [weakSelf reloadPatches]; };
            UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:creator];
            [weakSelf presentViewController:nav animated:YES completion:nil];
        }],
        [UIAction actionWithTitle:@"Crear parche de 2 reglas (.dm)"
                            image:[UIImage systemImageNamed:@"doc.on.doc.fill"]
                       identifier:nil
                          handler:^(__kindof UIAction *action) {
            (void)action;
            WQCreatePatchViewController *creator = [[WQCreatePatchViewController alloc] init];
            creator.twoRules = YES;
            creator.createAsDM = YES;
            creator.onCreated = ^(NSURL * _Nullable dmURL) {
                [weakSelf reloadPatches];
                if (dmURL) [weakSelf shareDMFile:dmURL fromView:weakSelf.view];
            };
            UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:creator];
            [weakSelf presentViewController:nav animated:YES completion:nil];
        }]
    ]];

    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithImage:[UIImage systemImageNamed:@"plus"] menu:menu];

    // Parches remotos: al terminar una sincronización se vuelve a pintar la lista.
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(reloadPatches)
                                               name:kDMRemotePatchesChanged object:nil];
    [self reloadPatches];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self reloadPatches];
    DMRemoteSync(NO);
}

- (void)reloadPatches {
    NSMutableArray<WQPatchItem *> *filtered = [NSMutableArray new];
    for (WQPatchItem *item in [[WQPatchManager sharedManager] allPatches]) {
        if (DMPatchMatchesSelectedMode(item)) [filtered addObject:item];
    }
    self.patches = filtered;
    [self.tableView reloadData];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    (void)controller;
    NSURL *url = urls.firstObject;
    if (!url) return;

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        NSError *err = nil;
        WQPatchItem *item = [[WQPatchManager sharedManager] importPatchFromURL:url password:nil error:&err];
        if (item) {
            [self reloadPatches];
            NSString *bid = item.bundleIdentifiers.firstObject ?: @"";
            NSString *msg = bid.length ? [NSString stringWithFormat:@"%@ (%@)", item.name, bid] : item.name;
            [self alert:@"Parche 3105 importado" msg:msg];
        } else {
            NSData *raw = [NSData dataWithContentsOfURL:url];
            NSString *extra = [NSString stringWithFormat:@"\n(%lu bytes)", (unsigned long)raw.length];
            [self alert:@"No se pudo importar"
                    msg:[(err.localizedDescription ?: @"Formato .3105 no reconocido.") stringByAppendingString:extra]];
        }
    });
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void)tableView; (void)section;
    return self.patches.count > 0 ? (NSInteger)self.patches.count : 1;
}

- (CGFloat)tableView:(UITableView *)tableView heightForRowAtIndexPath:(NSIndexPath *)indexPath {
    (void)tableView; (void)indexPath;
    return self.patches.count > 0 ? 96.0 : 110.0;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    cell.backgroundColor = [UIColor clearColor];
    cell.backgroundView = [UIView new];   // sin el fondo de vidrio de la celda: la tarjeta ya es el fondo
    cell.selectionStyle = UITableViewCellSelectionStyleNone;

    if (self.patches.count == 0) {
        UILabel *empty = [UILabel new];
        empty.translatesAutoresizingMaskIntoConstraints = NO;
        empty.numberOfLines = 0;
        empty.text = @"Sin parches. Toca + → \"Importar parche (.3105/.dm)\" para añadir uno, o \"Crear parche\", \"Crear parche (.dm)\" o \"Crear parche de 2 reglas\" para construirlo paso a paso.";
        empty.font = [UIFont systemFontOfSize:15 weight:UIFontWeightRegular];
        empty.textColor = [UIColor secondaryLabelColor];
        [cell.contentView addSubview:empty];
        [NSLayoutConstraint activateConstraints:@[
            [empty.leadingAnchor constraintEqualToAnchor:cell.contentView.leadingAnchor constant:20],
            [empty.trailingAnchor constraintEqualToAnchor:cell.contentView.trailingAnchor constant:-20],
            [empty.topAnchor constraintEqualToAnchor:cell.contentView.topAnchor constant:12],
            [empty.bottomAnchor constraintLessThanOrEqualToAnchor:cell.contentView.bottomAnchor constant:-12],
        ]];
        return cell;
    }

    WQPatchItem *patch = self.patches[(NSUInteger)indexPath.row];
    CGFloat initialWidth = MAX(tableView.bounds.size.width - 32, 200);
    UIView *card = [[UIView alloc] initWithFrame:CGRectMake(0, 0, initialWidth, 84)];
    WQStyleCardContainer(card, 20.0);
    // Auto Layout anclado a la celda: la tarjeta siempre cabe, sea cual sea el estilo o el ancho de la tabla.
    card.translatesAutoresizingMaskIntoConstraints = NO;
    [cell.contentView addSubview:card];

    UIImageView *iconView = [[UIImageView alloc] init];
    iconView.image = [UIImage systemImageNamed:@"bandage.fill"];
    iconView.contentMode = UIViewContentModeScaleAspectFit;
    iconView.tintColor = patch.isApplied
        ? [UIColor colorWithRed:0.114 green:0.388 blue:0.929 alpha:1.0]
        : [UIColor systemGrayColor];
    iconView.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:iconView];

    NSString *lock = (patch.isPasswordProtected && !patch.isUnlocked) ? @"🔒 " : @"";
    UILabel *titleLbl = [[UILabel alloc] init];
    titleLbl.text = [NSString stringWithFormat:@"%@%@", lock, patch.name];
    titleLbl.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
    titleLbl.textColor = [UIColor labelColor];
    titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:titleLbl];

    NSString *target = patch.bundleIdentifiers.firstObject ?: @"Sin Bundle ID";
    NSInteger count = MAX((NSInteger)patch.rulesCount, 1);
    UILabel *subLbl = [[UILabel alloc] init];
    subLbl.numberOfLines = 2;
    NSString *badge = DMRemoteBadge(patch.packageID);
    subLbl.text = [NSString stringWithFormat:@"%ld %@ ·\n%@%@", (long)count, count == 1 ? @"archivo" : @"archivos", target,
                   badge.length ? [@" · " stringByAppendingString:badge] : @""];
    subLbl.font = [UIFont systemFontOfSize:13 weight:UIFontWeightRegular];
    subLbl.textColor = [UIColor secondaryLabelColor];
    subLbl.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:subLbl];

    UISwitch *toggle = [[UISwitch alloc] init];
    toggle.on = patch.isApplied;
    toggle.tag = indexPath.row;
    [toggle addTarget:self action:@selector(toggleChanged:) forControlEvents:UIControlEventValueChanged];
    toggle.translatesAutoresizingMaskIntoConstraints = NO;
    [toggle setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [toggle setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [card addSubview:toggle];

    [NSLayoutConstraint activateConstraints:@[
        [card.leadingAnchor constraintEqualToAnchor:cell.contentView.leadingAnchor constant:16],
        [card.trailingAnchor constraintEqualToAnchor:cell.contentView.trailingAnchor constant:-16],
        [card.topAnchor constraintEqualToAnchor:cell.contentView.topAnchor constant:6],
        [card.bottomAnchor constraintEqualToAnchor:cell.contentView.bottomAnchor constant:-6],

        [iconView.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [iconView.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],
        [iconView.widthAnchor constraintEqualToConstant:24],
        [iconView.heightAnchor constraintEqualToConstant:24],

        [toggle.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [toggle.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],

        [titleLbl.leadingAnchor constraintEqualToAnchor:iconView.trailingAnchor constant:12],
        [titleLbl.trailingAnchor constraintEqualToAnchor:toggle.leadingAnchor constant:-8],
        [titleLbl.topAnchor constraintEqualToAnchor:card.topAnchor constant:14],

        [subLbl.leadingAnchor constraintEqualToAnchor:titleLbl.leadingAnchor],
        [subLbl.trailingAnchor constraintEqualToAnchor:toggle.leadingAnchor constant:-8],
        [subLbl.topAnchor constraintEqualToAnchor:titleLbl.bottomAnchor constant:3],
    ]];

    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    if (self.patches.count == 0 || (NSUInteger)indexPath.row >= self.patches.count) return;
    WQPatchItem *patch = self.patches[(NSUInteger)indexPath.row];
    UITableViewCell *cell = [tableView cellForRowAtIndexPath:indexPath];
    __weak typeof(self) weakSelf = self;

    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:patch.name
                                                                   message:nil
                                                            preferredStyle:UIAlertControllerStyleActionSheet];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Exportar parche (.3105)"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *a) {
        (void)a;
        [weakSelf exportPatch:patch fromView:cell];
    }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Editar parche"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *a) {
        (void)a;
        [weakSelf editPatch:patch];
    }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Exportar parche (.dm)"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *a) {
        (void)a;
        [weakSelf exportDMForPatch:patch fromView:cell];
    }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Eliminar parche"
                                              style:UIAlertActionStyleDestructive
                                            handler:^(UIAlertAction *a) {
        (void)a;
        [weakSelf confirmDeletePatch:patch];
    }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"Cancelar" style:UIAlertActionStyleCancel handler:nil]];
    sheet.popoverPresentationController.sourceView = cell ?: self.view;
    sheet.popoverPresentationController.sourceRect = (cell ?: self.view).bounds;
    [self presentViewController:sheet animated:YES completion:nil];
}

// Mantener presionado un parche: exportar, editar o eliminar.
- (UIContextMenuConfiguration *)tableView:(UITableView *)tableView
contextMenuConfigurationForRowAtIndexPath:(NSIndexPath *)indexPath
                                    point:(CGPoint)point {
    (void)point;
    if (self.patches.count == 0 || (NSUInteger)indexPath.row >= self.patches.count) return nil;
    WQPatchItem *patch = self.patches[(NSUInteger)indexPath.row];
    __weak typeof(self) weakSelf = self;
    return [UIContextMenuConfiguration configurationWithIdentifier:nil
                                                   previewProvider:nil
                                                    actionProvider:^UIMenu * _Nullable(NSArray<UIMenuElement *> *suggested) {
        (void)suggested;
        UIAction *export = [UIAction actionWithTitle:@"Exportar parche (.3105)"
                                               image:[UIImage systemImageNamed:@"square.and.arrow.up"]
                                          identifier:nil
                                             handler:^(__kindof UIAction *action) {
            (void)action;
            [weakSelf exportPatch:patch fromView:[tableView cellForRowAtIndexPath:indexPath]];
        }];
        UIAction *edit = [UIAction actionWithTitle:@"Editar parche"
                                             image:[UIImage systemImageNamed:@"pencil"]
                                        identifier:nil
                                           handler:^(__kindof UIAction *action) {
            (void)action;
            [weakSelf editPatch:patch];
        }];
        UIAction *exportDM = [UIAction actionWithTitle:@"Exportar parche (.dm)"
                                                 image:[UIImage systemImageNamed:@"doc.fill"]
                                            identifier:nil
                                             handler:^(__kindof UIAction *action) {
            (void)action;
            [weakSelf exportDMForPatch:patch fromView:[tableView cellForRowAtIndexPath:indexPath]];
        }];
        UIAction *del = [UIAction actionWithTitle:@"Eliminar parche"
                                            image:[UIImage systemImageNamed:@"trash"]
                                       identifier:nil
                                          handler:^(__kindof UIAction *action) {
            (void)action;
            [weakSelf confirmDeletePatch:patch];
        }];
        del.attributes = UIMenuElementAttributesDestructive;
        return [UIMenu menuWithTitle:patch.name children:@[export, edit, exportDM, del]];
    }];
}

- (void)exportPatch:(WQPatchItem *)patch fromView:(nullable UIView *)source {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *pkgPath = [[docs stringByAppendingPathComponent:@"WQPatches3105/Packages"]
        stringByAppendingPathComponent:[NSString stringWithFormat:@"%@.3105", patch.packageID]];
    if (![[NSFileManager defaultManager] fileExistsAtPath:pkgPath]) {
        [self alert:@"No encontrado" msg:@"No se encontró el archivo .3105 guardado."];
        return;
    }
    // Compartir con el nombre del parche (no con el UUID interno).
    NSString *exportName = [NSString stringWithFormat:@"%@.3105", WQPatchExportBaseName(patch.name, patch.packageID)];
    NSString *exportPath = [[pkgPath stringByDeletingLastPathComponent] stringByAppendingPathComponent:exportName];
    if (![exportPath isEqualToString:pkgPath]) {
        [[NSFileManager defaultManager] removeItemAtPath:exportPath error:nil];
        [[NSFileManager defaultManager] copyItemAtPath:pkgPath toPath:exportPath error:nil];
    }
    NSURL *shareURL = [[NSFileManager defaultManager] fileExistsAtPath:exportPath] ? [NSURL fileURLWithPath:exportPath] : [NSURL fileURLWithPath:pkgPath];
    UIActivityViewController *av = [[UIActivityViewController alloc] initWithActivityItems:@[shareURL]
                                                                     applicationActivities:nil];
    av.popoverPresentationController.sourceView = source ?: self.view;
    av.popoverPresentationController.sourceRect = (source ?: self.view).bounds;
    [self presentViewController:av animated:YES completion:nil];
}

- (void)shareDMFile:(NSURL *)url fromView:(nullable UIView *)source {
    UIActivityViewController *av = [[UIActivityViewController alloc] initWithActivityItems:@[url]
                                                                      applicationActivities:nil];
    av.popoverPresentationController.sourceView = source ?: self.view;
    av.popoverPresentationController.sourceRect = (source ?: self.view).bounds;
    [self presentViewController:av animated:YES completion:nil];
}

// Exportar como .dm (formato propio /DMPATCH): si el parche está protegido
// y no se ha desbloqueado, se pide la contraseña para poder leerlo.
- (void)exportDMForPatch:(WQPatchItem *)patch fromView:(nullable UIView *)source {
    if (patch.isPasswordProtected && !patch.isUnlocked) {
        __weak typeof(self) weakSelf = self;
        [self promptPassword:^(NSString * _Nullable pwd) {
            if (pwd.length) [weakSelf doExportDMForPatch:patch password:pwd fromView:source];
        }];
        return;
    }
    [self doExportDMForPatch:patch password:nil fromView:source];
}

- (void)doExportDMForPatch:(WQPatchItem *)patch password:(nullable NSString *)pwd fromView:(nullable UIView *)source {
    NSError *err = nil;
    NSURL *url = [[WQPatchManager sharedManager] exportDMFileForPackageID:patch.packageID password:pwd error:&err];
    if (!url) {
        [self alert:@"No se pudo exportar" msg:err.localizedDescription ?: @"Error desconocido."];
        return;
    }
    [self shareDMFile:url fromView:source];
}

- (void)confirmDeletePatch:(WQPatchItem *)patch {
    __weak typeof(self) weakSelf = self;
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Eliminar parche"
                                                               message:[NSString stringWithFormat:@"¿Eliminar \"%@\"? Si está activo se desactivará primero.", patch.name]
                                                        preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"Cancelar" style:UIAlertActionStyleCancel handler:nil]];
    [a addAction:[UIAlertAction actionWithTitle:@"Eliminar" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *act) {
        (void)act;
        [weakSelf deletePatch:patch];
    }]];
    [self presentViewController:a animated:YES completion:nil];
}

- (void)deletePatch:(WQPatchItem *)patch {
    if (patch.isApplied) {
        NSError *offErr = nil;
        if (![[WQPatchManager sharedManager] setPatchActive:NO packageID:patch.packageID password:nil error:&offErr]) {
            [self alert:@"Error al desactivar" msg:offErr.localizedDescription ?: @"No se pudo desactivar el parche."];
            [self reloadPatches];
            return;
        }
    }
    NSError *err = nil;
    if (![[WQPatchManager sharedManager] deletePatchWithPackageID:patch.packageID error:&err]) {
        [self alert:@"No se pudo eliminar" msg:err.localizedDescription ?: @"Error desconocido."];
    }
    [self reloadPatches];
}

- (void)editPatch:(WQPatchItem *)patch {
    if (patch.isApplied) {
        [self alert:@"Parche activo" msg:@"Desactiva el parche antes de editarlo."];
        return;
    }
    if (patch.isPasswordProtected && !patch.isUnlocked) {
        __weak typeof(self) weakSelf = self;
        [self promptPassword:^(NSString * _Nullable pwd) {
            if (pwd.length) [weakSelf presentEditorForPatch:patch password:pwd];
        }];
        return;
    }
    [self presentEditorForPatch:patch password:nil];
}

- (void)presentEditorForPatch:(WQPatchItem *)patch password:(nullable NSString *)pwd {
    NSError *err = nil;
    NSArray<WQPatchRuleItem *> *rules = [[WQPatchManager sharedManager] unlockAndReadRulesForPackageID:patch.packageID
                                                                                               password:pwd
                                                                                                  error:&err];
    if (!rules) {
        [self alert:@"No se pudo abrir" msg:err.localizedDescription ?: @"No se pudo leer el parche."];
        return;
    }
    if (rules.count == 0) {
        [self alert:@"No se puede editar" msg:@"Este parche privado oculta sus reglas."];
        return;
    }
    BOOL single = rules.count == 1;
    WQPatchRuleItem *rule = rules.firstObject;

    // Full-screen editor (like DMFILES' patch form), presented modally.
    (void)single; (void)rule;
    WQPatchEditViewController *editor = [[WQPatchEditViewController alloc] initWithPatch:patch rules:rules];
    __weak typeof(self) weakSelf = self;
    editor.onSaved = ^{ [weakSelf reloadPatches]; };
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:editor];
    [self presentViewController:nav animated:YES completion:nil];
}

- (void)toggleChanged:(UISwitch *)sender {
    if (sender.tag < 0 || (NSUInteger)sender.tag >= self.patches.count) return;
    WQPatchItem *patch = self.patches[(NSUInteger)sender.tag];
    BOOL active = sender.isOn;

    if (active && patch.isPasswordProtected && !patch.isUnlocked) {
        [self promptPassword:^(NSString * _Nullable pwd) {
            if (!pwd) {
                [sender setOn:NO animated:YES];
                return;
            }
            [self applyToggle:YES patch:patch password:pwd sender:sender];
        }];
    } else {
        [self applyToggle:active patch:patch password:nil sender:sender];
    }
}

- (void)applyToggle:(BOOL)active patch:(WQPatchItem *)patch password:(nullable NSString *)pwd sender:(UISwitch *)sender {
    NSError *err = nil;
    BOOL ok = [[WQPatchManager sharedManager] setPatchActive:active packageID:patch.packageID password:pwd error:&err];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!ok) {
            [sender setOn:!active animated:YES];
            [self alert:active ? @"Error al activar" : @"Error al desactivar"
                    msg:err.localizedDescription ?: @"No se pudo completar la operación."];
        } else {
            [self reloadPatches];
        }
    });
}

- (void)promptPassword:(void (^)(NSString * _Nullable pwd))completion {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Parche protegido"
                                                               message:@"Introduce la contraseña para activarlo."
                                                        preferredStyle:UIAlertControllerStyleAlert];
    [a addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.secureTextEntry = YES;
        tf.placeholder = @"Contraseña";
    }];
    [a addAction:[UIAlertAction actionWithTitle:@"Cancelar" style:UIAlertActionStyleCancel handler:^(UIAlertAction *act) {
        (void)act;
        if (completion) completion(nil);
    }]];
    [a addAction:[UIAlertAction actionWithTitle:@"Desbloquear" style:UIAlertActionStyleDefault handler:^(UIAlertAction *act) {
        (void)act;
        if (completion) completion(a.textFields.firstObject.text);
    }]];
    [self presentViewController:a animated:YES completion:nil];
}

- (void)alert:(NSString *)title msg:(NSString *)msg {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:title message:msg preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:a animated:YES completion:nil];
}

@end

#pragma mark - Importación externa (.3105 desde otras apps)

void wq_import_patch3105_url(UIViewController * _Nullable host, NSURL *url) {
    if (!url.isFileURL) return;
    NSError *err = nil;
    WQPatchItem *item = [[WQPatchManager sharedManager] importPatchFromURL:url password:nil error:&err];
    if (!item) {
        if (!host) return;
        UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Error al importar .3105"
                                                                   message:err.localizedDescription ?: @"Archivo inválido."
                                                            preferredStyle:UIAlertControllerStyleAlert];
        [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
        [host presentViewController:a animated:YES completion:nil];
        return;
    }

    if (!host) return;
    UINavigationController *nav = [host isKindOfClass:[UINavigationController class]]
        ? (UINavigationController *)host
        : host.navigationController;

    if ([nav.topViewController isKindOfClass:[WQPatchesViewController class]]) {
        [(WQPatchesViewController *)nav.topViewController performSelector:@selector(reloadPatches)];
    } else if (nav) {
        [nav pushViewController:[WQPatchesViewController new] animated:YES];
    } else {
        UINavigationController *modalNav = [[UINavigationController alloc] initWithRootViewController:[WQPatchesViewController new]];
        [host presentViewController:modalNav animated:YES completion:nil];
    }
}

#pragma mark - Parches por defecto desde Supabase (catálogo, mantenimiento)

// El administrador (tu IPA admin) sube, elimina o pone en mantenimiento parches
// en Supabase; esta app solo LEE con la clave anon:
//  • app_config.maintenance = true  → pantalla de mantenimiento que bloquea la app.
//  • patches.status = 'active'      → se descarga e importa solo.
//  • patches.status = 'maintenance' → se descarga pero no se puede activar.
//  • patches.status = 'hidden' o fila borrada → se elimina del dispositivo
//    (si está activado, se elimina cuando el usuario lo desactive).
//  • patches.version sube → se vuelve a descargar (si no está activado).
// Si no hay red o Supabase falla, no se cambia nada (la app sigue funcionando).

static NSString *const kDMRemoteStateKey = @"DMRemotePatchState";   // id remoto → {packageID, version, status, message}
static NSString *const kDMRemoteMaintCacheKey = @"DMRemoteMaintCache"; // {on, msg} ultimo estado conocido (pantalla al instante al abrir)

static BOOL DMRemoteConfigured(void) {
    NSString *u = DMSupabaseURL();
    NSString *k = DMSupabaseAnon();
    return u.length > 0 && k.length > 0 && ![u containsString:@"TU-PROYECTO"] && ![k containsString:@"TU_ANON"];
}

static NSString *DMStr(id value) {
    return [value isKindOfClass:[NSString class]] ? value : nil;
}

static NSDictionary *DMRemoteLoadState(void) {
    return [NSUserDefaults.standardUserDefaults dictionaryForKey:kDMRemoteStateKey] ?: @{};
}

static void DMRemoteSaveState(NSDictionary *state) {
    [NSUserDefaults.standardUserDefaults setObject:state forKey:kDMRemoteStateKey];
}

static void DMSetMaintenance(BOOL on, NSString *message);

static void DMCacheMaintenance(BOOL on, NSString *message) {
    [NSUserDefaults.standardUserDefaults setObject:@{ @"on": @(on), @"msg": message ?: @"" } forKey:kDMRemoteMaintCacheKey];
}

static void DMApplyCachedMaintenance(void) {
    NSDictionary *c = [NSUserDefaults.standardUserDefaults dictionaryForKey:kDMRemoteMaintCacheKey];
    if ([c isKindOfClass:[NSDictionary class]]) DMSetMaintenance([c[@"on"] boolValue], DMStr(c[@"msg"]));
}

static BOOL DMRemoteInMaintenance(NSString *packageID, NSString **message) {
    for (NSDictionary *st in DMRemoteLoadState().allValues) {
        if (![st isKindOfClass:[NSDictionary class]] || ![DMStr(st[@"packageID"]) isEqualToString:packageID]) continue;
        if (![DMStr(st[@"status"]) isEqualToString:@"maintenance"]) return NO;
        if (message) *message = DMStr(st[@"message"]);
        return YES;
    }
    return NO;
}

static NSString *DMRemoteBadge(NSString *packageID) {
    for (NSDictionary *st in DMRemoteLoadState().allValues) {
        if (![st isKindOfClass:[NSDictionary class]] || ![DMStr(st[@"packageID"]) isEqualToString:packageID]) continue;
        return [DMStr(st[@"status"]) isEqualToString:@"maintenance"] ? @"🛠 En mantenimiento" : @"Oficial";
    }
    return nil;
}

#pragma mark Red

static NSMutableURLRequest *DMSupabaseRequest(NSString *pathAndQuery) {
    NSURL *url = [NSURL URLWithString:[DMSupabaseURL() stringByAppendingString:pathAndQuery]];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url
                                                           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                       timeoutInterval:12];
    [request setValue:DMSupabaseAnon() forHTTPHeaderField:@"apikey"];
    [request setValue:[@"Bearer " stringByAppendingString:DMSupabaseAnon()] forHTTPHeaderField:@"Authorization"];
    return request;
}

// `done` recibe el JSON (o nil si falló); se llama en un hilo de fondo.
static void DMFetchJSON(NSString *pathAndQuery, void (^done)(id json)) {
    NSURLSessionDataTask *task = [NSURLSession.sharedSession dataTaskWithRequest:DMSupabaseRequest(pathAndQuery)
        completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        NSInteger status = [response isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)response).statusCode : 0;
        id json = nil;
        if (!error && status == 200 && data.length > 0 && data.length < 2 * 1024 * 1024)
            json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        done(json);
    }];
    [task resume];
}

// POST JSON a Supabase; `done` recibe el JSON (o nil), en hilo de fondo como DMFetchJSON.
static void DMPostJSON(NSString *pathAndQuery, NSDictionary *body, void (^done)(id json)) {
    NSMutableURLRequest *request = DMSupabaseRequest(pathAndQuery);
    request.HTTPMethod = @"POST";
    request.HTTPBody = [NSJSONSerialization dataWithJSONObject:body ?: @{} options:0 error:nil];
    [request setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    NSURLSessionDataTask *task = [NSURLSession.sharedSession dataTaskWithRequest:request
        completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        NSInteger status = [response isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)response).statusCode : 0;
        id json = nil;
        if (!error && (status == 200 || status == 201) && data.length > 0)
            json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        done(json);
    }];
    [task resume];
}

// Descarga un archivo del bucket privado a un temporal con su extensión. `done` en el hilo principal.
static void DMDownloadPatch(NSString *filePath, NSString *ext, void (^done)(NSURL *fileURL)) {
    NSString *encoded = [filePath stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLPathAllowedCharacterSet];
    NSString *path = [NSString stringWithFormat:@"/storage/v1/object/%@/%@", DM_SUPABASE_BUCKET, encoded ?: filePath]; // bucket privado: va con apikey anon
    NSMutableURLRequest *request = DMSupabaseRequest(path);
    request.timeoutInterval = 30;
    NSURLSessionDownloadTask *task = [NSURLSession.sharedSession downloadTaskWithRequest:request
        completionHandler:^(NSURL *location, NSURLResponse *response, NSError *error) {
        NSInteger status = [response isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)response).statusCode : 0;
        NSURL *dest = nil;
        if (!error && status == 200 && location) {
            NSDictionary *attrs = [NSFileManager.defaultManager attributesOfItemAtPath:location.path error:nil];
            if ([attrs fileSize] > 0 && [attrs fileSize] <= 20u * 1024u * 1024u) {
                NSString *name = [NSString stringWithFormat:@"dm-%@.%@", NSUUID.UUID.UUIDString, ext];
                dest = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:name]];
                if (![NSFileManager.defaultManager moveItemAtURL:location toURL:dest error:nil]) dest = nil;
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{ done(dest); });
    }];
    [task resume];
}

#pragma mark Pantalla de mantenimiento (bloquea toda la app)

@interface DMMaintenanceViewController : UIViewController
@property (nonatomic, copy) NSString *message;
@end

@implementation DMMaintenanceViewController {
    UILabel *_bodyLabel;
}

- (void)setMessage:(NSString *)message {
    _message = [message copy];
    _bodyLabel.text = _message;
}

- (UILabel *)label:(NSString *)text size:(CGFloat)size weight:(UIFontWeight)weight color:(UIColor *)color {
    UILabel *l = [UILabel new];
    l.text = text;
    l.font = [UIFont systemFontOfSize:size weight:weight];
    l.textColor = color;
    l.textAlignment = NSTextAlignmentCenter;
    l.numberOfLines = 0;
    return l;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;

    // Resplandor naranja radial arriba
    UIView *glow = [UIView new];
    glow.backgroundColor = [[UIColor orangeColor] colorWithAlphaComponent:0.16];
    glow.layer.cornerRadius = 160;
    glow.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:glow];
    [NSLayoutConstraint activateConstraints:@[
        [glow.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [glow.topAnchor constraintEqualToAnchor:self.view.topAnchor constant:40],
        [glow.widthAnchor constraintEqualToConstant:320].active = YES,
        [glow.heightAnchor constraintEqualToConstant:320].active = YES,
    ]];

    // Icono: aro naranja + wrench
    UIView *ring = [UIView new];
    ring.layer.cornerRadius = 55;
    ring.layer.borderWidth = 2;
    ring.layer.borderColor = UIColor.orangeColor.CGColor;
    ring.translatesAutoresizingMaskIntoConstraints = NO;
    UIImageView *icon = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"wrench.and.screwdriver.fill"]];
    icon.tintColor = UIColor.orangeColor;
    icon.contentMode = UIViewContentModeScaleAspectFit;
    icon.translatesAutoresizingMaskIntoConstraints = NO;
    [ring addSubview:icon];
    [NSLayoutConstraint activateConstraints:@[
        [ring.widthAnchor constraintEqualToConstant:110].active = YES,
        [ring.heightAnchor constraintEqualToConstant:110].active = YES,
        [icon.centerXAnchor constraintEqualToAnchor:ring.centerXAnchor],
        [icon.centerYAnchor constraintEqualToAnchor:ring.centerYAnchor],
        [icon.widthAnchor constraintEqualToConstant:44].active = YES,
        [icon.heightAnchor constraintEqualToConstant:44].active = YES,
    ]];

    UILabel *title = [[UILabel alloc] init];
    title.attributedText = [[NSMutableAttributedString alloc] initWithString:@"MANTENIMIENTO" attributes:@{
        NSFontAttributeName: [UIFont systemFontOfSize:26 weight:UIFontWeightHeavy],
        NSKernAttributeName: @3.0,
        NSForegroundColorAttributeName: UIColor.whiteColor,
    }];
    title.textAlignment = NSTextAlignmentCenter;

    UILabel *body = [self label:self.message ?: @"" size:14 weight:UIFontWeightMedium color:[UIColor.whiteColor colorWithAlphaComponent:0.7]];
    _bodyLabel = body;

    UILabel *footer = [self label:@"🔨 Volveremos pronto" size:11 weight:UIFontWeightMedium color:[UIColor.whiteColor colorWithAlphaComponent:0.4]];

    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 28;
    stack.alignment = UIStackViewAlignmentCenter;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [stack addArrangedSubview:ring];
    UIStackView *texts = [[UIStackView alloc] init];
    texts.axis = UILayoutConstraintAxisVertical;
    texts.spacing = 12;
    texts.alignment = UIStackViewAlignmentCenter;
    [texts addArrangedSubview:title];
    [texts addArrangedSubview:body];
    [stack addArrangedSubview:texts];
    UIView *sp = [UIView new];
    [stack addArrangedSubview:sp];
    [stack setCustomSpacing:120 afterView:sp];
    [stack addArrangedSubview:footer];
    [self.view addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
        [stack.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24],
        [stack.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24],
    ]];
}

@end

static UIWindow *gDMMaintenanceWindow;

static void DMSetMaintenance(BOOL on, NSString *message) {
    if (!on) {
        gDMMaintenanceWindow.hidden = YES;
        gDMMaintenanceWindow = nil;
        return;
    }
    NSString *text = message.length ? message : @"DM Files está en mantenimiento. Vuelve a intentarlo en unos minutos.";
    if (gDMMaintenanceWindow) {
        ((DMMaintenanceViewController *)gDMMaintenanceWindow.rootViewController).message = text;
        return;
    }
    UIWindowScene *scene = nil;
    for (UIScene *candidate in UIApplication.sharedApplication.connectedScenes) {
        if ([candidate isKindOfClass:[UIWindowScene class]] && candidate.activationState == UISceneActivationStateForegroundActive) {
            scene = (UIWindowScene *)candidate;
            break;
        }
    }
    UIWindow *window = scene ? [[UIWindow alloc] initWithWindowScene:scene] : [[UIWindow alloc] init];
    window.windowLevel = UIWindowLevelAlert + 100;
    DMMaintenanceViewController *vc = [DMMaintenanceViewController new];
    vc.message = text;
    window.rootViewController = vc;
    [window makeKeyAndVisible];
    gDMMaintenanceWindow = window;
}

#pragma mark Sincronización

// Descarga en serie los parches de `queue` y los importa. Hilo principal.
static void DMRemoteProcessDownloads(NSArray<NSDictionary *> *queue, NSUInteger index,
                                     NSMutableDictionary *state, void (^done)(void)) {
    if (index >= queue.count) {
        DMRemoteSaveState(state);
        done();
        return;
    }
    NSDictionary *patch = queue[index];
    NSString *remoteID = DMStr(patch[@"id"]);
    NSString *filePath = DMStr(patch[@"file_path"]);
    NSString *ext = [DMStr(patch[@"file_ext"]) isEqualToString:@"dm"] ? @"dm" : @"3105";
    DMDownloadPatch(filePath, ext, ^(NSURL *file) {
        if (file) {
            WQPatchManager *manager = [WQPatchManager sharedManager];
            NSMutableDictionary *entry = state[remoteID];
            NSString *oldPackageID = DMStr(entry[@"packageID"]);
            NSError *error = nil;
            WQPatchItem *item = [manager importPatchFromURL:file password:nil error:&error];
            if (item) {
                // Un .dm se importa con id nuevo cada vez: se quita la copia anterior.
                if (oldPackageID.length && ![oldPackageID isEqualToString:item.packageID])
                    [manager deletePatchWithPackageID:oldPackageID error:nil];
                entry[@"packageID"] = item.packageID;
                entry[@"version"] = @([patch[@"version"] integerValue]);
            }
            [NSFileManager.defaultManager removeItemAtURL:file error:nil];
        }
        DMRemoteProcessDownloads(queue, index + 1, state, done);
    });
}

// Compara el catálogo remoto con lo que hay en el dispositivo. Hilo principal.
static void DMRemoteApplyCatalog(NSArray *catalog, void (^done)(void)) {
    WQPatchManager *manager = [WQPatchManager sharedManager];
    NSMutableDictionary<NSString *, WQPatchItem *> *byPackage = [NSMutableDictionary new];
    for (WQPatchItem *item in [manager allPatches]) byPackage[item.packageID] = item;

    NSMutableDictionary *state = [NSMutableDictionary new];
    [DMRemoteLoadState() enumerateKeysAndObjectsUsingBlock:^(id key, id obj, BOOL *stop) {
        (void)stop;
        if ([key isKindOfClass:[NSString class]] && [obj isKindOfClass:[NSDictionary class]])
            state[key] = [obj mutableCopy];
    }];

    NSMutableSet<NSString *> *remoteIDs = [NSMutableSet new];
    NSMutableArray<NSDictionary *> *queue = [NSMutableArray new];
    for (id raw in catalog) {
        if (![raw isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary *patch = raw;
        NSString *remoteID = DMStr(patch[@"id"]);
        NSString *status = DMStr(patch[@"status"]);
        if (!remoteID.length || !DMStr(patch[@"file_path"]).length) continue;
        if (![status isEqualToString:@"active"] && ![status isEqualToString:@"maintenance"]) continue;   // hidden: se trata como borrado
        [remoteIDs addObject:remoteID];

        NSMutableDictionary *entry = state[remoteID] ?: [NSMutableDictionary new];
        entry[@"status"] = status;
        entry[@"message"] = DMStr(patch[@"maintenance_message"]) ?: @"";
        entry[@"name"] = DMStr(patch[@"name"]) ?: @"";
        entry[@"mode"] = DMStr(patch[@"mode"]) ?: @"both";
        state[remoteID] = entry;

        WQPatchItem *local = DMStr(entry[@"packageID"]) ? byPackage[DMStr(entry[@"packageID"])] : nil;
        NSInteger remoteVersion = [patch[@"version"] integerValue];
        BOOL outdated = remoteVersion > [entry[@"version"] integerValue];
        // Si está activado no se reemplaza: se actualiza cuando el usuario lo desactive.
        if (!local || (outdated && !local.isApplied)) [queue addObject:patch];
    }

    // Eliminados u ocultos por el administrador.
    for (NSString *remoteID in state.allKeys) {
        if ([remoteIDs containsObject:remoteID]) continue;
        NSString *packageID = DMStr(state[remoteID][@"packageID"]);
        WQPatchItem *local = packageID.length ? byPackage[packageID] : nil;
        if (!local) { [state removeObjectForKey:remoteID]; continue; }
        if (local.isApplied) continue;   // se elimina cuando el usuario lo desactive
        if ([manager deletePatchWithPackageID:packageID error:nil]) [state removeObjectForKey:remoteID];
    }

    DMRemoteProcessDownloads(queue, 0, state, done);
}

static BOOL gDMRemoteSyncing;

static void DMRemoteSync(BOOL force) {
    if (!DMRemoteConfigured() || gDMRemoteSyncing) return;
    static CFAbsoluteTime last;
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    if (!force && now - last < 30) return;
    last = now;
    gDMRemoteSyncing = YES;

    __block BOOL configDone = NO, catalogDone = NO;
    void (^finish)(void) = ^{
        if (configDone && catalogDone) {
            gDMRemoteSyncing = NO;
            [NSNotificationCenter.defaultCenter postNotificationName:kDMRemotePatchesChanged object:nil];
        }
    };

    // 1) Configuracion PRIMERO y por su cuenta: la pantalla de mantenimiento
    //    aparece en cuanto llega, sin esperar el catalogo.
    DMFetchJSON(@"/rest/v1/app_config?id=eq.1&select=maintenance,maintenance_message", ^(id json) {
        if ([json isKindOfClass:[NSArray class]]) {
            NSDictionary *row = [json isKindOfClass:[NSArray class]] ? ((NSArray *)json).firstObject : nil;
            BOOL on = [row[@"maintenance"] boolValue];
            NSString *msg = DMStr(row[@"maintenance_message"]);
            DMCacheMaintenance(on, msg);
            dispatch_async(dispatch_get_main_queue(), ^{ DMSetMaintenance(on, msg); });
        }
        configDone = YES;
        finish();
    });

    // 2) Catalogo de parches (en segundo plano, no bloquea el mantenimiento).
    DMFetchJSON(@"/rest/v1/patches?select=id,name,file_path,file_ext,version,status,maintenance_message,sort_order,mode&order=sort_order.asc",
                ^(id json) {
        if (![json isKindOfClass:[NSArray class]]) { catalogDone = YES; finish(); return; }
        DMRemoteApplyCatalog(json, ^{ catalogDone = YES; finish(); });
    });
}


#pragma mark - Acceso (login con key, modo Normal/Max, key revocada/congelada)

typedef NS_ENUM(NSInteger, DMGateState) {
    DMGateStateLogin,
    DMGateStateMode,
    DMGateStateRevoked,
    DMGateStateFrozen
};

static void DMGateShow(DMGateState state, NSString *message);
static void DMGateDismiss(void);
static void DMGateValidateKey(NSString *key, void (^done)(NSString * _Nullable status, NSString * _Nullable mode, NSString * _Nullable expires));

@interface DMGateViewController : UIViewController <UITextFieldDelegate> {
    UIScrollView *_scroll;
    AVPlayerLayer *_bgLayer;
    AVPlayerLooper *_looper;
    UIView *_fieldBox;
    UIButton *_loginButton;
    UILabel *_errorLabel;
    BOOL _showPassword;
}
@property (nonatomic, assign) DMGateState gateState;
@property (nonatomic, copy) NSString *gateMessage;
@property (nonatomic, strong) UITextField *keyField;
- (void)rebuild;
@end

static UIColor *DMRedAccent(void) { return [UIColor colorWithRed:0.90 green:0.09 blue:0.11 alpha:1]; }
static UIColor *DMRedAccentBright(void) { return [UIColor colorWithRed:1.00 green:0.20 blue:0.20 alpha:1]; }
static UIColor *DMRedDeep(void) { return [UIColor colorWithRed:0.55 green:0.03 blue:0.05 alpha:1]; }
static UIColor *DMCardColor(void) { return [UIColor colorWithRed:0.07 green:0.04 blue:0.04 alpha:0.92]; }
static UIImage *DMImg(NSString *name) {
    NSString *p = [[NSBundle mainBundle] pathForResource:name ofType:@"png"];
    return p ? [UIImage imageWithContentsOfFile:p] : nil;
}
static UIImage *DMGradientImage(NSArray<UIColor *> *colors) {
    UIGraphicsBeginImageContextWithOptions(CGSizeMake(240, 56), NO, 0);
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    NSMutableArray *cols = [NSMutableArray new];
    for (UIColor *c in colors) [cols addObject:(id)c.CGColor];
    CGGradientRef g = CGGradientCreateWithColors(cs, (__bridge CFArrayRef)cols, NULL);
    CGContextDrawLinearGradient(ctx, g, CGPointMake(0, 0), CGPointMake(240, 56), 0);
    UIImage *img = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    CGGradientRelease(g);
    CGColorSpaceRelease(cs);
    return img;
}

@implementation DMGateViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    [self setupBackground];
    _scroll = [[UIScrollView alloc] initWithFrame:self.view.bounds];
    _scroll.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _scroll.showsVerticalScrollIndicator = NO;
    [self.view addSubview:_scroll];
    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(dismissKeyboard)];
    tap.cancelsTouchesInView = NO;
    [self.view addGestureRecognizer:tap];
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(keyboardWillShow:) name:UIKeyboardWillShowNotification object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(keyboardWillHide:) name:UIKeyboardWillHideNotification object:nil];
    [self rebuild];
}

- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    _bgLayer.frame = self.view.bounds;
}

- (void)setupBackground {
    NSString *vp = [[NSBundle mainBundle] pathForResource:@"background" ofType:@"mp4"];
    if (vp) {
        AVPlayer *player = [AVPlayer playerWithURL:[NSURL fileURLWithPath:vp]];
        AVPlayerLayer *layer = [AVPlayerLayer playerLayerWithPlayer:player];
        layer.videoGravity = AVLayerVideoGravityResizeAspectFill;
        layer.frame = self.view.bounds;
        [self.view.layer addSublayer:layer];
        _bgLayer = layer;
        _looper = [[AVPlayerLooper alloc] initWithPlayer:player templateItem:player.currentItem];
        [player play];
    } else {
        UIImageView *iv = [[UIImageView alloc] initWithImage:DMImg(@"SantoBackground")];
        iv.contentMode = UIViewContentModeScaleAspectFill;
        iv.clipsToBounds = YES;
        iv.frame = self.view.bounds;
        iv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        [self.view addSubview:iv];
    }
    CAGradientLayer *veil = [CAGradientLayer layer];
    veil.frame = self.view.bounds;
    veil.colors = @[(id)UIColor.clearColor.CGColor, (id)[UIColor.blackColor colorWithAlphaComponent:0.30].CGColor, (id)[UIColor.blackColor colorWithAlphaComponent:0.78].CGColor];
    veil.locations = @[@0.0, @0.5, @1.0];
    veil.autoresizingMask = kCALayerWidthSizable | kCALayerHeightSizable;
    [self.view.layer addSublayer:veil];
}

- (void)dismissKeyboard { [self.view endEditing:YES]; }

- (void)keyboardWillShow:(NSNotification *)n {
    CGRect kb = [n.userInfo[UIKeyboardFrameEndUserInfoKey] CGRectValue];
    UIEdgeInsets insets = _scroll.contentInset;
    insets.bottom = kb.size.height + 16;
    _scroll.contentInset = insets;
    _scroll.scrollIndicatorInsets = insets;
    if (self.keyField) [_scroll scrollRectToVisible:self.keyField.frame animated:YES];
}

- (void)keyboardWillHide:(NSNotification *)n {
    (void)n;
    UIEdgeInsets insets = _scroll.contentInset;
    insets.bottom = 0;
    _scroll.contentInset = insets;
    _scroll.scrollIndicatorInsets = insets;
}

- (UILabel *)label:(NSString *)text size:(CGFloat)size weight:(UIFontWeight)weight color:(UIColor *)color align:(NSTextAlignment)align {
    UILabel *l = [UILabel new];
    l.text = text;
    l.font = [UIFont systemFontOfSize:size weight:weight];
    l.textColor = color;
    l.textAlignment = align;
    l.numberOfLines = 0;
    return l;
}

- (UIView *)cardViewWithCorner:(CGFloat)radius {
    UIView *v = [UIView new];
    v.backgroundColor = DMCardColor();
    v.layer.cornerRadius = radius;
    v.layer.borderWidth = 1;
    v.layer.borderColor = [DMRedDeep() colorWithAlphaComponent:0.8].CGColor;
    return v;
}

- (UIImageView *)logoView:(CGFloat)size {
    UIImageView *iv = [[UIImageView alloc] initWithImage:DMImg(@"SantoLogo")];
    if (!iv.image) iv.image = [UIImage systemImageNamed:@"crown.fill"];
    iv.contentMode = UIViewContentModeScaleAspectFill;
    iv.clipsToBounds = YES;
    iv.layer.cornerRadius = size * 0.22;
    iv.layer.borderWidth = 1.5;
    iv.layer.borderColor = [DMRedAccentBright() colorWithAlphaComponent:0.6].CGColor;
    [iv.widthAnchor constraintEqualToConstant:size].active = YES;
    [iv.heightAnchor constraintEqualToConstant:size].active = YES;
    return iv;
}

- (UILabel *)pillLabel:(NSString *)text {
    UILabel *l = [self label:text size:10 weight:UIFontWeightHeavy color:[UIColor.whiteColor colorWithAlphaComponent:0.85] align:NSTextAlignmentCenter];
    l.backgroundColor = DMCardColor();
    l.layer.cornerRadius = 14;
    l.layer.borderWidth = 1;
    l.layer.borderColor = DMRedDeep().CGColor;
    l.clipsToBounds = YES;
    return l;
}

- (void)rebuild {
    for (UIView *v in _scroll.subviews) [v removeFromSuperview];
    _loginButton = nil;
    _errorLabel = nil;
    _fieldBox = nil;
    switch (self.gateState) {
        case DMGateStateLogin: [self buildLogin]; break;
        case DMGateStateMode: [self buildMode]; break;
        case DMGateStateRevoked: [self buildBlockedRevoked]; break;
        case DMGateStateFrozen: [self buildBlockedFrozen]; break;
    }
    [_scroll setContentOffset:CGPointZero animated:NO];
}

- (void)wrapInScroll:(UIStackView *)stack {
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [_scroll addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:_scroll.topAnchor],
        [stack.bottomAnchor constraintEqualToAnchor:_scroll.bottomAnchor],
        [stack.leadingAnchor constraintEqualToAnchor:_scroll.leadingAnchor],
        [stack.trailingAnchor constraintEqualToAnchor:_scroll.trailingAnchor],
        [stack.widthAnchor constraintEqualToAnchor:_scroll.widthAnchor],
    ]];
}

- (void)buildLogin {
    UIStackView *outer = [[UIStackView alloc] init];
    outer.axis = UILayoutConstraintAxisVertical;
    outer.spacing = 0;
    outer.alignment = UIStackViewAlignmentFill;

    UILabel *badge = [self pillLabel:@"●  SISTEMA ACTIVO"];
    [badge.heightAnchor constraintEqualToConstant:28].active = YES;
    UIView *badgeWrap = [UIView new];
    [badgeWrap addSubview:badge];
    badge.translatesAutoresizingMaskIntoConstraints = NO;
    [NSLayoutConstraint activateConstraints:@[
        [badge.centerXAnchor constraintEqualToAnchor:badgeWrap.centerXAnchor],
        [badge.topAnchor constraintEqualToAnchor:badgeWrap.topAnchor constant:16],
        [badge.bottomAnchor constraintEqualToAnchor:badgeWrap.bottomAnchor constant:-8],
    ]];
    [outer addArrangedSubview:badgeWrap];

    UIView *spacer = [UIView new];
    [spacer.heightAnchor constraintEqualToConstant:230].active = YES;
    [outer addArrangedSubview:spacer];

    UIView *card = [self cardViewWithCorner:22];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    UIStackView *cardStack = [[UIStackView alloc] init];
    cardStack.axis = UILayoutConstraintAxisVertical;
    cardStack.spacing = 16;
    cardStack.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:cardStack];
    [NSLayoutConstraint activateConstraints:@[
        [cardStack.topAnchor constraintEqualToAnchor:card.topAnchor constant:20],
        [cardStack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-18],
        [cardStack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:18],
        [cardStack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-18],
    ]];

    UIStackView *header = [[UIStackView alloc] init];
    header.axis = UILayoutConstraintAxisVertical;
    header.spacing = 10;
    header.alignment = UIStackViewAlignmentCenter;
    [header addArrangedSubview:[self logoView:62]];
    UILabel *appLabel = [[UILabel alloc] init];
    appLabel.attributedText = [[NSMutableAttributedString alloc] initWithString:@"SANTO CLIENTS" attributes:@{
        NSFontAttributeName: [UIFont systemFontOfSize:14 weight:UIFontWeightHeavy],
        NSKernAttributeName: @2.5,
        NSForegroundColorAttributeName: DMRedAccentBright(),
    }];
    appLabel.textAlignment = NSTextAlignmentCenter;
    [header addArrangedSubview:appLabel];
    [cardStack addArrangedSubview:header];

    UIView *welcome = [self cardViewWithCorner:12];
    welcome.backgroundColor = [UIColor.whiteColor colorWithAlphaComponent:0.05];
    UIStackView *wRow = [[UIStackView alloc] init];
    wRow.axis = UILayoutConstraintAxisHorizontal;
    wRow.spacing = 12;
    wRow.alignment = UIStackViewAlignmentCenter;
    wRow.translatesAutoresizingMaskIntoConstraints = NO;
    [welcome addSubview:wRow];
    [NSLayoutConstraint activateConstraints:@[
        [wRow.topAnchor constraintEqualToAnchor:welcome.topAnchor constant:12],
        [wRow.bottomAnchor constraintEqualToAnchor:welcome.bottomAnchor constant:-12],
        [wRow.leadingAnchor constraintEqualToAnchor:welcome.leadingAnchor constant:14],
        [wRow.trailingAnchor constraintEqualToAnchor:welcome.trailingAnchor constant:-14],
    ]];
    UIImageView *lockIv = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"lock.shield.fill"]];
    lockIv.tintColor = DMRedAccentBright();
    lockIv.contentMode = UIViewContentModeScaleAspectFit;
    [lockIv.widthAnchor constraintEqualToConstant:22].active = YES;
    [lockIv.heightAnchor constraintEqualToConstant:22].active = YES;
    [wRow addArrangedSubview:lockIv];
    UIStackView *wTexts = [[UIStackView alloc] init];
    wTexts.axis = UILayoutConstraintAxisVertical;
    wTexts.spacing = 3;
    [wTexts addArrangedSubview:[self label:@"Acceso restringido" size:13 weight:UIFontWeightBold color:UIColor.whiteColor align:NSTextAlignmentLeft]];
    [wTexts addArrangedSubview:[self label:@"Introduce tu clave para continuar" size:11 weight:UIFontWeightMedium color:[UIColor.whiteColor colorWithAlphaComponent:0.62] align:NSTextAlignmentLeft]];
    [wRow addArrangedSubview:wTexts];
    [cardStack addArrangedSubview:welcome];

    UIView *fieldBox = [self cardViewWithCorner:12];
    fieldBox.backgroundColor = [UIColor.whiteColor colorWithAlphaComponent:0.05];
    _fieldBox = fieldBox;
    UIStackView *fRow = [[UIStackView alloc] init];
    fRow.axis = UILayoutConstraintAxisHorizontal;
    fRow.spacing = 10;
    fRow.alignment = UIStackViewAlignmentCenter;
    fRow.translatesAutoresizingMaskIntoConstraints = NO;
    [fieldBox addSubview:fRow];
    [NSLayoutConstraint activateConstraints:@[
        [fRow.topAnchor constraintEqualToAnchor:fieldBox.topAnchor constant:14],
        [fRow.bottomAnchor constraintEqualToAnchor:fieldBox.bottomAnchor constant:-14],
        [fRow.leadingAnchor constraintEqualToAnchor:fieldBox.leadingAnchor constant:16],
        [fRow.trailingAnchor constraintEqualToAnchor:fieldBox.trailingAnchor constant:-12],
    ]];
    UIImageView *keyIv = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"key.fill"]];
    keyIv.tintColor = [DMRedAccentBright() colorWithAlphaComponent:0.85];
    [keyIv.widthAnchor constraintEqualToConstant:18].active = YES;
    [keyIv.heightAnchor constraintEqualToConstant:18].active = YES;
    [fRow addArrangedSubview:keyIv];
    UITextField *tf = [[UITextField alloc] initWithFrame:CGRectZero];
    tf.placeholder = @"Introduce tu clave...";
    tf.textColor = UIColor.whiteColor;
    tf.tintColor = DMRedAccentBright();
    tf.font = [UIFont systemFontOfSize:15];
    tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.secureTextEntry = YES;
    tf.returnKeyType = UIReturnKeyGo;
    tf.delegate = self;
    [tf addTarget:self action:@selector(fieldChanged) forControlEvents:UIControlEventEditingChanged];
    self.keyField = tf;
    [fRow addArrangedSubview:tf];
    UIButton *pasteBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [pasteBtn setImage:[UIImage systemImageNamed:@"doc.on.clipboard"] forState:UIControlStateNormal];
    pasteBtn.tintColor = [DMRedAccentBright() colorWithAlphaComponent:0.9];
    [pasteBtn addTarget:self action:@selector(pasteTapped) forControlEvents:UIControlEventTouchUpInside];
    [fRow addArrangedSubview:pasteBtn];
    UIButton *eyeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [eyeBtn setImage:[UIImage systemImageNamed:@"eye.fill"] forState:UIControlStateNormal];
    eyeBtn.tintColor = [DMRedAccentBright() colorWithAlphaComponent:0.9];
    [eyeBtn addTarget:self action:@selector(eyeTapped:) forControlEvents:UIControlEventTouchUpInside];
    [fRow addArrangedSubview:eyeBtn];
    [cardStack addArrangedSubview:fieldBox];

    UIButtonConfiguration *cfg = [UIButtonConfiguration filledButtonConfiguration];
    cfg.cornerStyle = UIButtonConfigurationCornerStyleCapsule;
    UIImage *grad = DMGradientImage(@[DMRedAccentBright(), DMRedAccent(), DMRedDeep()]);
    [cfg setBackgroundImage:grad forState:UIControlStateNormal];
    cfg.contentInsets = NSDirectionalEdgeInsetsMake(16, 20, 16, 20);
    UIButton *btn = [UIButton buttonWithConfiguration:cfg primaryAction:nil];
    [btn setTitle:@"ENTRAR" forState:UIControlStateNormal];
    btn.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightHeavy];
    [btn addTarget:self action:@selector(loginTapped) forControlEvents:UIControlEventTouchUpInside];
    _loginButton = btn;
    [cardStack addArrangedSubview:btn];

    UILabel *err = [self label:self.gateMessage ?: @"" size:12 weight:UIFontWeightSemibold color:[UIColor colorWithRed:1 green:0.36 blue:0.36 alpha:1] align:NSTextAlignmentCenter];
    err.hidden = !self.gateMessage.length;
    _errorLabel = err;
    [cardStack addArrangedSubview:err];

    UIStackView *dots = [[UIStackView alloc] init];
    dots.axis = UILayoutConstraintAxisHorizontal;
    dots.spacing = 20;
    dots.alignment = UIStackViewAlignmentCenter;
    dots.distribution = UIStackViewDistributionFillEqually;
    for (NSString *t in @[@"● Online", @"● v2.0", @"● Beta"]) {
        UILabel *d = [self label:t size:10 weight:UIFontWeightSemibold color:[UIColor.whiteColor colorWithAlphaComponent:0.62] align:NSTextAlignmentCenter];
        if ([t containsString:@"Online"]) d.textColor = DMRedAccentBright();
        [dots addArrangedSubview:d];
    }
    UIView *dotsWrap = [UIView new];
    dots.translatesAutoresizingMaskIntoConstraints = NO;
    [dotsWrap addSubview:dots];
    [NSLayoutConstraint activateConstraints:@[
        [dots.centerXAnchor constraintEqualToAnchor:dotsWrap.centerXAnchor],
        [dots.topAnchor constraintEqualToAnchor:dotsWrap.topAnchor],
        [dots.bottomAnchor constraintEqualToAnchor:dotsWrap.bottomAnchor],
    ]];
    [cardStack addArrangedSubview:dotsWrap];

    UIView *cardOuter = [UIView new];
    [cardOuter addSubview:card];
    [NSLayoutConstraint activateConstraints:@[
        [card.topAnchor constraintEqualToAnchor:cardOuter.topAnchor],
        [card.bottomAnchor constraintEqualToAnchor:cardOuter.bottomAnchor],
        [card.leadingAnchor constraintEqualToAnchor:cardOuter.leadingAnchor constant:20],
        [card.trailingAnchor constraintEqualToAnchor:cardOuter.trailingAnchor constant:-20],
    ]];
    [outer addArrangedSubview:cardOuter];

    UIView *sp2 = [UIView new];
    [sp2.heightAnchor constraintEqualToConstant:22].active = YES;
    [outer addArrangedSubview:sp2];
    UILabel *footer = [self label:@"🔨 Hecho por didierxitx7" size:11 weight:UIFontWeightMedium color:[UIColor.whiteColor colorWithAlphaComponent:0.62] align:NSTextAlignmentCenter];
    [outer addArrangedSubview:footer];
    UIView *sp3 = [UIView new];
    [sp3.heightAnchor constraintEqualToConstant:24].active = YES;
    [outer addArrangedSubview:sp3];

    [self wrapInScroll:outer];
    [self updateLoginButtonState];
}

- (void)updateLoginButtonState {
    BOOL empty = !self.keyField.text.length;
    _loginButton.enabled = !empty;
    _loginButton.alpha = empty ? 0.45 : 1.0;
}

- (void)fieldChanged { [self updateLoginButtonState]; }

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    (void)textField;
    [self loginTapped];
    return YES;
}

- (void)pasteTapped {
    NSString *t = [UIPasteboard.generalPasteboard.string stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (t.length) {
        self.keyField.text = t;
        [self updateLoginButtonState];
    }
}

- (void)eyeTapped:(UIButton *)sender {
    _showPassword = !_showPassword;
    self.keyField.secureTextEntry = !_showPassword;
    [sender setImage:[UIImage systemImageNamed:_showPassword ? @"eye.slash.fill" : @"eye.fill"] forState:UIControlStateNormal];
}

- (void)shakeField {
    CABasicAnimation *anim = [CABasicAnimation animationWithKeyPath:@"position.x"];
    anim.values = @[@-10, @10, @-8, @8, @0];
    anim.duration = 0.35;
    anim.repeatCount = 1;
    [_fieldBox.layer addAnimation:anim forKey:@"shake"];
}

- (UIButton *)modeCard:(NSString *)title subtitle:(NSString *)subtitle imageName:(NSString *)imageName systemIcon:(NSString *)systemIcon tag:(NSInteger)tag {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeCustom];
    b.backgroundColor = DMCardColor();
    b.layer.cornerRadius = 14;
    b.layer.borderWidth = 1;
    b.layer.borderColor = DMRedDeep().CGColor;
    b.tag = tag;
    [b addTarget:self action:@selector(modeTapped:) forControlEvents:UIControlEventTouchUpInside];
    UIView *iconBox = [UIView new];
    iconBox.backgroundColor = tag == 0 ? [[UIColor orangeColor] colorWithAlphaComponent:0.18] : [DMRedAccent() colorWithAlphaComponent:0.18];
    iconBox.layer.cornerRadius = 10;
    iconBox.layer.borderWidth = 1;
    iconBox.layer.borderColor = [UIColor.whiteColor colorWithAlphaComponent:0.18].CGColor;
    iconBox.translatesAutoresizingMaskIntoConstraints = NO;
    [iconBox.widthAnchor constraintEqualToConstant:48].active = YES;
    [iconBox.heightAnchor constraintEqualToConstant:48].active = YES;
    UIImage *img = DMImg(imageName);
    UIImageView *giv = [[UIImageView alloc] initWithImage:img ?: [UIImage systemImageNamed:systemIcon]];
    giv.contentMode = UIViewContentModeScaleAspectFill;
    giv.clipsToBounds = YES;
    giv.tintColor = tag == 0 ? [UIColor orangeColor] : DMRedAccentBright();
    giv.translatesAutoresizingMaskIntoConstraints = NO;
    [iconBox addSubview:giv];
    [NSLayoutConstraint activateConstraints:@[
        [giv.centerXAnchor constraintEqualToAnchor:iconBox.centerXAnchor],
        [giv.centerYAnchor constraintEqualToAnchor:iconBox.centerYAnchor],
        [giv.widthAnchor constraintEqualToConstant:img ? 48 : 24].active = YES,
        [giv.heightAnchor constraintEqualToConstant:img ? 48 : 24].active = YES,
    ]];
    UILabel *t1 = [self label:title size:16 weight:UIFontWeightHeavy color:UIColor.whiteColor align:NSTextAlignmentLeft];
    UILabel *t2 = [self label:subtitle size:11 weight:UIFontWeightMedium color:[UIColor.whiteColor colorWithAlphaComponent:0.62] align:NSTextAlignmentLeft];
    UIStackView *texts = [[UIStackView alloc] init];
    texts.axis = UILayoutConstraintAxisVertical;
    texts.spacing = 4;
    [texts addArrangedSubview:t1];
    [texts addArrangedSubview:t2];
    UIImageView *chev = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"chevron.right"]];
    chev.tintColor = DMRedAccentBright();
    chev.contentMode = UIViewContentModeScaleAspectFit;
    [chev.widthAnchor constraintEqualToConstant:22].active = YES;
    [chev.heightAnchor constraintEqualToConstant:22].active = YES;
    UIStackView *row = [[UIStackView alloc] init];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.spacing = 14;
    row.alignment = UIStackViewAlignmentCenter;
    row.translatesAutoresizingMaskIntoConstraints = NO;
    [row addArrangedSubview:iconBox];
    [row addArrangedSubview:texts];
    UIView *sp = [UIView new];
    [row addArrangedSubview:sp];
    [row addArrangedSubview:chev];
    [b addSubview:row];
    [NSLayoutConstraint activateConstraints:@[
        [row.topAnchor constraintEqualToAnchor:b.topAnchor constant:14],
        [row.bottomAnchor constraintEqualToAnchor:b.bottomAnchor constant:-14],
        [row.leadingAnchor constraintEqualToAnchor:b.leadingAnchor constant:16],
        [row.trailingAnchor constraintEqualToAnchor:b.trailingAnchor constant:-16],
    ]];
    return b;
}

- (NSString *)daysText {
    NSString *exp = [NSUserDefaults.standardUserDefaults stringForKey:@"DMGateExpires"];
    if (!exp.length) return @"Sin expiración";
    NSISO8601DateFormatter *f = [NSISO8601DateFormatter new];
    NSDate *d = [f dateFromString:exp];
    if (!d) return @"Sin expiración";
    NSTimeInterval diff = [d timeIntervalSinceNow];
    if (diff <= 0) return @"Expirada";
    NSInteger days = (NSInteger)(diff / 86400);
    if (days > 1) return [NSString stringWithFormat:@"%ld días", (long)days];
    if (days == 1) return @"1 día";
    NSInteger hours = (NSInteger)(diff / 3600);
    if (hours >= 1) return [NSString stringWithFormat:@"%ldh %ldm", (long)hours, (long)((NSInteger)(diff / 60) % 60)];
    return [NSString stringWithFormat:@"%ldm", (long)(diff / 60)];
}

- (void)buildMode {
    UIStackView *outer = [[UIStackView alloc] init];
    outer.axis = UILayoutConstraintAxisVertical;
    outer.spacing = 0;
    outer.alignment = UIStackViewAlignmentFill;

    UIStackView *header = [[UIStackView alloc] init];
    header.axis = UILayoutConstraintAxisHorizontal;
    header.spacing = 14;
    header.alignment = UIStackViewAlignmentCenter;
    header.layoutMarginsRelativeArrangement = YES;
    header.directionalLayoutMargins = NSDirectionalEdgeInsetsMake(14, 20, 0, 20);
    [header addArrangedSubview:[self logoView:52]];
    UIStackView *ht = [[UIStackView alloc] init];
    ht.axis = UILayoutConstraintAxisVertical;
    ht.spacing = 3;
    [ht addArrangedSubview:[self label:@"SANTO CLIENTS" size:19 weight:UIFontWeightHeavy color:UIColor.whiteColor align:NSTextAlignmentLeft]];
    [ht addArrangedSubview:[self label:@"● PANEL ACTIVO" size:10 weight:UIFontWeightHeavy color:DMRedAccentBright() align:NSTextAlignmentLeft]];
    [header addArrangedSubview:ht];
    UIView *spH = [UIView new];
    [header addArrangedSubview:spH];
    [outer addArrangedSubview:header];

    UIView *spacer = [UIView new];
    [spacer.heightAnchor constraintEqualToConstant:250].active = YES;
    [outer addArrangedSubview:spacer];

    UILabel *pill = [self pillLabel:@"Selecciona tu versión del juego"];
    pill.font = [UIFont systemFontOfSize:13 weight:UIFontWeightSemibold];
    pill.textColor = [UIColor.whiteColor colorWithAlphaComponent:0.85];
    UIView *pillWrap = [UIView new];
    pill.translatesAutoresizingMaskIntoConstraints = NO;
    [pillWrap addSubview:pill];
    [NSLayoutConstraint activateConstraints:@[
        [pill.centerXAnchor constraintEqualToAnchor:pillWrap.centerXAnchor],
        [pill.topAnchor constraintEqualToAnchor:pillWrap.topAnchor],
        [pill.bottomAnchor constraintEqualToAnchor:pillWrap.bottomAnchor],
        [pill.heightAnchor constraintEqualToConstant:36].active = YES,
    ]];
    [outer addArrangedSubview:pillWrap];

    UIView *sp18 = [UIView new];
    [sp18.heightAnchor constraintEqualToConstant:18].active = YES;
    [outer addArrangedSubview:sp18];

    UIButton *normalBtn = [self modeCard:@"FREE FIRE TH" subtitle:@"Abrir panel de control" imageName:@"ffnormal" systemIcon:@"flame.fill" tag:0];
    UIButton *maxBtn = [self modeCard:@"FREE FIRE MAX" subtitle:@"Abrir panel de control" imageName:@"ffmax" systemIcon:@"bolt.fill" tag:1];
    UIView *cardsWrap = [UIView new];
    UIStackView *cards = [[UIStackView alloc] init];
    cards.axis = UILayoutConstraintAxisVertical;
    cards.spacing = 14;
    cards.translatesAutoresizingMaskIntoConstraints = NO;
    [cards addArrangedSubview:normalBtn];
    [cards addArrangedSubview:maxBtn];
    [cardsWrap addSubview:cards];
    [NSLayoutConstraint activateConstraints:@[
        [cards.topAnchor constraintEqualToAnchor:cardsWrap.topAnchor],
        [cards.bottomAnchor constraintEqualToAnchor:cardsWrap.bottomAnchor],
        [cards.leadingAnchor constraintEqualToAnchor:cardsWrap.leadingAnchor constant:20],
        [cards.trailingAnchor constraintEqualToAnchor:cardsWrap.trailingAnchor constant:-20],
    ]];
    [outer addArrangedSubview:cardsWrap];

    UIView *sp18b = [UIView new];
    [sp18b.heightAnchor constraintEqualToConstant:18].active = YES;
    [outer addArrangedSubview:sp18b];

    UIView *profile = [self cardViewWithCorner:14];
    profile.translatesAutoresizingMaskIntoConstraints = NO;
    UIStackView *pRow = [[UIStackView alloc] init];
    pRow.axis = UILayoutConstraintAxisHorizontal;
    pRow.spacing = 12;
    pRow.alignment = UIStackViewAlignmentCenter;
    pRow.translatesAutoresizingMaskIntoConstraints = NO;
    [profile addSubview:pRow];
    [NSLayoutConstraint activateConstraints:@[
        [pRow.topAnchor constraintEqualToAnchor:profile.topAnchor constant:12],
        [pRow.bottomAnchor constraintEqualToAnchor:profile.bottomAnchor constant:-12],
        [pRow.leadingAnchor constraintEqualToAnchor:profile.leadingAnchor constant:14],
        [pRow.trailingAnchor constraintEqualToAnchor:profile.trailingAnchor constant:-14],
    ]];
    UIImageView *person = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"person.fill"]];
    person.tintColor = DMRedAccentBright();
    [person.widthAnchor constraintEqualToConstant:22].active = YES;
    [pRow addArrangedSubview:person];
    UIStackView *pTexts = [[UIStackView alloc] init];
    pTexts.axis = UILayoutConstraintAxisVertical;
    pTexts.spacing = 3;
    NSString *keyTxt = [NSUserDefaults.standardUserDefaults stringForKey:@"DMGateKey"] ?: @"SIN KEY";
    UILabel *kL = [self label:keyTxt size:14 weight:UIFontWeightBold color:UIColor.whiteColor align:NSTextAlignmentLeft];
    kL.font = [UIFont monospacedSystemFontOfSize:14 weight:UIFontWeightBold];
    [pTexts addArrangedSubview:kL];
    [pTexts addArrangedSubview:[self label:@"Usuario" size:10 weight:UIFontWeightMedium color:[UIColor.whiteColor colorWithAlphaComponent:0.62] align:NSTextAlignmentLeft]];
    [pRow addArrangedSubview:pTexts];
    UIView *spP = [UIView new];
    [pRow addArrangedSubview:spP];
    UILabel *days = [self label:[self daysText] size:11 weight:UIFontWeightBold color:DMRedAccentBright() align:NSTextAlignmentCenter];
    days.backgroundColor = [DMRedAccent() colorWithAlphaComponent:0.16];
    days.layer.cornerRadius = 14;
    days.layer.borderWidth = 1;
    days.layer.borderColor = [DMRedAccentBright() colorWithAlphaComponent:0.5].CGColor;
    days.clipsToBounds = YES;
    [days.widthAnchor constraintGreaterThanOrEqualToConstant:86].active = YES;
    [days.heightAnchor constraintEqualToConstant:28].active = YES;
    [pRow addArrangedSubview:days];
    UIView *profileWrap = [UIView new];
    profile.translatesAutoresizingMaskIntoConstraints = NO;
    [profileWrap addSubview:profile];
    [NSLayoutConstraint activateConstraints:@[
        [profile.topAnchor constraintEqualToAnchor:profileWrap.topAnchor],
        [profile.bottomAnchor constraintEqualToAnchor:profileWrap.bottomAnchor],
        [profile.leadingAnchor constraintEqualToAnchor:profileWrap.leadingAnchor constant:20],
        [profile.trailingAnchor constraintEqualToAnchor:profileWrap.trailingAnchor constant:-20],
    ]];
    [outer addArrangedSubview:profileWrap];

    UIView *sp22 = [UIView new];
    [sp22.heightAnchor constraintEqualToConstant:22].active = YES;
    [outer addArrangedSubview:sp22];
    UILabel *footer = [self label:@"🔨 Hecho por didierxitx7" size:11 weight:UIFontWeightMedium color:[UIColor.whiteColor colorWithAlphaComponent:0.62] align:NSTextAlignmentCenter];
    [outer addArrangedSubview:footer];
    UIView *sp30 = [UIView new];
    [sp30.heightAnchor constraintEqualToConstant:30].active = YES;
    [outer addArrangedSubview:sp30];

    [self wrapInScroll:outer];
}

- (UIView *)blockedIconView:(NSString *)icon tint:(UIColor *)tint {
    UIView *box = [UIView new];
    [box.widthAnchor constraintEqualToConstant:120].active = YES;
    [box.heightAnchor constraintEqualToConstant:120].active = YES;
    UIView *ring = [UIView new];
    ring.layer.cornerRadius = 60;
    ring.layer.borderWidth = 2;
    ring.layer.borderColor = tint.CGColor;
    ring.translatesAutoresizingMaskIntoConstraints = NO;
    [box addSubview:ring];
    [NSLayoutConstraint activateConstraints:@[
        [ring.centerXAnchor constraintEqualToAnchor:box.centerXAnchor],
        [ring.centerYAnchor constraintEqualToAnchor:box.centerYAnchor],
        [ring.widthAnchor constraintEqualToConstant:120].active = YES,
        [ring.heightAnchor constraintEqualToConstant:120].active = YES,
    ]];
    UIImageView *iv = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:icon]];
    iv.tintColor = tint;
    iv.contentMode = UIViewContentModeScaleAspectFit;
    iv.translatesAutoresizingMaskIntoConstraints = NO;
    [box addSubview:iv];
    [NSLayoutConstraint activateConstraints:@[
        [iv.centerXAnchor constraintEqualToAnchor:box.centerXAnchor],
        [iv.centerYAnchor constraintEqualToAnchor:box.centerYAnchor],
        [iv.widthAnchor constraintEqualToConstant:50].active = YES,
        [iv.heightAnchor constraintEqualToConstant:50].active = YES,
    ]];
    return box;
}

- (void)buildBlockedRevoked {
    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 24;
    stack.alignment = UIStackViewAlignmentCenter;
    UIView *top = [UIView new];
    [top.heightAnchor constraintEqualToConstant:60].active = YES;
    [stack addArrangedSubview:top];
    [stack addArrangedSubview:[self blockedIconView:@"lock.slash.fill" tint:[UIColor colorWithRed:0.9 green:0.2 blue:0.2 alpha:1]]];
    UIStackView *texts = [[UIStackView alloc] init];
    texts.axis = UILayoutConstraintAxisVertical;
    texts.spacing = 12;
    texts.alignment = UIStackViewAlignmentCenter;
    [texts addArrangedSubview:[self label:@"ACCESO REVOCADO" size:26 weight:UIFontWeightHeavy color:UIColor.whiteColor align:NSTextAlignmentCenter]];
    [texts addArrangedSubview:[self label:@"Tu key ha sido desactivada, baneada o expirada." size:14 weight:UIFontWeightMedium color:[UIColor.whiteColor colorWithAlphaComponent:0.7] align:NSTextAlignmentCenter]];
    [texts addArrangedSubview:[self label:@"Contacta al administrador para más información." size:12 weight:UIFontWeightRegular color:[UIColor.whiteColor colorWithAlphaComponent:0.5] align:NSTextAlignmentCenter]];
    [stack addArrangedSubview:texts];
    UIView *sp = [UIView new];
    [stack addArrangedSubview:sp];
    [stack setCustomSpacing:120 afterView:sp];
    UILabel *footer = [self label:@"Hecho por didierxitx7" size:11 weight:UIFontWeightMedium color:[UIColor.whiteColor colorWithAlphaComponent:0.4] align:NSTextAlignmentCenter];
    [stack addArrangedSubview:footer];
    UIView *bot = [UIView new];
    [bot.heightAnchor constraintEqualToConstant:30].active = YES;
    [stack addArrangedSubview:bot];
    [self wrapInScroll:stack];
}

- (void)buildBlockedFrozen {
    UIStackView *stack = [[UIStackView alloc] init];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 32;
    stack.alignment = UIStackViewAlignmentCenter;
    UIView *top = [UIView new];
    [top.heightAnchor constraintEqualToConstant:60].active = YES;
    [stack addArrangedSubview:top];
    [stack addArrangedSubview:[self blockedIconView:@"snowflake" tint:UIColor.systemCyanColor]];
    UIStackView *texts = [[UIStackView alloc] init];
    texts.axis = UILayoutConstraintAxisVertical;
    texts.spacing = 12;
    texts.alignment = UIStackViewAlignmentCenter;
    [texts addArrangedSubview:[self label:@"KEY CONGELADA" size:26 weight:UIFontWeightHeavy color:UIColor.whiteColor align:NSTextAlignmentCenter]];
    [texts addArrangedSubview:[self label:@"Tu key ha sido congelada temporalmente." size:14 weight:UIFontWeightMedium color:[UIColor.whiteColor colorWithAlphaComponent:0.7] align:NSTextAlignmentCenter]];
    [texts addArrangedSubview:[self label:@"Contacta al administrador para reactivarla." size:12 weight:UIFontWeightRegular color:[UIColor.whiteColor colorWithAlphaComponent:0.5] align:NSTextAlignmentCenter]];
    [stack addArrangedSubview:texts];
    UIView *sp = [UIView new];
    [stack addArrangedSubview:sp];
    [stack setCustomSpacing:120 afterView:sp];
    UIButtonConfiguration *cfg = [UIButtonConfiguration filledButtonConfiguration];
    cfg.cornerStyle = UIButtonConfigurationCornerStyleCapsule;
    cfg.baseBackgroundColor = [UIColor.whiteColor colorWithAlphaComponent:0.10];
    cfg.title = @"REINTENTAR";
    UIButton *retry = [UIButton buttonWithConfiguration:cfg primaryAction:nil];
    retry.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightHeavy];
    retry.layer.borderWidth = 1;
    retry.layer.borderColor = [UIColor.whiteColor colorWithAlphaComponent:0.3].CGColor;
    retry.layer.cornerRadius = 22;
    [retry addTarget:self action:@selector(retryTapped) forControlEvents:UIControlEventTouchUpInside];
    [stack addArrangedSubview:retry];
    UIView *bot = [UIView new];
    [bot.heightAnchor constraintEqualToConstant:40].active = YES;
    [stack addArrangedSubview:bot];
    [self wrapInScroll:stack];
}

- (void)loginTapped {
    NSString *key = [[self.keyField.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] uppercaseString];
    if (!key.length) return;
    [self.view endEditing:YES];
    _loginButton.enabled = NO;
    [_loginButton setTitle:@"VERIFICANDO..." forState:UIControlStateNormal];
    DMGateValidateKey(key, ^(NSString *status, NSString *mode, NSString *expires) {
        dispatch_async(dispatch_get_main_queue(), ^{
            NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
            if (expires.length) [d setObject:expires forKey:@"DMGateExpires"];
            if (!status) {
                self.gateMessage = @"No se pudo validar la key (revisa tu conexión y que exista la tabla access_keys en Supabase) e inténtalo de nuevo.";
                [self rebuild];
                [self shakeField];
                return;
            }
            [d setObject:key forKey:@"DMGateKey"];
            [d setObject:status forKey:@"DMGateStatus"];
            [d setObject:mode ?: @"both" forKey:@"DMGateMode"];
            if ([status isEqualToString:@"active"]) {
                if ([mode isEqualToString:@"both"] && ![d stringForKey:@"DMSelectedMode"].length) {
                    self.gateMessage = nil;
                    self.gateState = DMGateStateMode;
                    [self rebuild];
                } else {
                    if (![d stringForKey:@"DMSelectedMode"].length && mode.length && ![mode isEqualToString:@"both"])
                        [d setObject:mode forKey:@"DMSelectedMode"];
                    DMGateDismiss();
                    [NSNotificationCenter.defaultCenter postNotificationName:kDMRemotePatchesChanged object:nil];
                }
            } else if ([status isEqualToString:@"revoked"]) {
                self.gateMessage = nil; self.gateState = DMGateStateRevoked; [self rebuild];
            } else if ([status isEqualToString:@"frozen"]) {
                self.gateMessage = nil; self.gateState = DMGateStateFrozen; [self rebuild];
            } else {
                self.gateMessage = @"Clave no encontrada";
                self.gateState = DMGateStateLogin;
                [self rebuild];
                [self shakeField];
            }
        });
    });
}

- (void)modeTapped:(UIButton *)sender {
    [NSUserDefaults.standardUserDefaults setObject:(sender.tag == 1 ? @"max" : @"normal") forKey:@"DMSelectedMode"];
    DMGateDismiss();
    [NSNotificationCenter.defaultCenter postNotificationName:kDMRemotePatchesChanged object:nil];
}

- (void)retryTapped {
    NSString *key = [NSUserDefaults.standardUserDefaults stringForKey:@"DMGateKey"];
    if (!key.length) {
        self.gateMessage = nil;
        self.gateState = DMGateStateLogin;
        [self rebuild];
        return;
    }
    DMGateValidateKey(key, ^(NSString *status, NSString *mode, NSString *expires) {
        dispatch_async(dispatch_get_main_queue(), ^{
            NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
            if (expires.length) [d setObject:expires forKey:@"DMGateExpires"];
            if (!status) return;
            [d setObject:status forKey:@"DMGateStatus"];
            [d setObject:mode ?: @"both" forKey:@"DMGateMode"];
            if ([status isEqualToString:@"active"]) {
                if ([mode isEqualToString:@"both"] && ![d stringForKey:@"DMSelectedMode"].length) {
                    self.gateMessage = nil; self.gateState = DMGateStateMode; [self rebuild];
                } else {
                    if (![d stringForKey:@"DMSelectedMode"].length && mode.length && ![mode isEqualToString:@"both"])
                        [d setObject:mode forKey:@"DMSelectedMode"];
                    DMGateDismiss();
                    [NSNotificationCenter.defaultCenter postNotificationName:kDMRemotePatchesChanged object:nil];
                }
            } else if ([status isEqualToString:@"revoked"]) {
                self.gateMessage = nil; self.gateState = DMGateStateRevoked; [self rebuild];
            } else if ([status isEqualToString:@"frozen"]) {
                self.gateMessage = nil; self.gateState = DMGateStateFrozen; [self rebuild];
            } else {
                self.gateMessage = nil; self.gateState = DMGateStateLogin; [self rebuild];
            }
        });
    });
}

@end

static UIWindow *gDMGateWindow;

static void DMGateDismiss(void) {
    gDMGateWindow.hidden = YES;
    gDMGateWindow = nil;
}

static void DMGateShow(DMGateState state, NSString *message) {
    UIWindowScene *scene = nil;
    for (UIScene *candidate in UIApplication.sharedApplication.connectedScenes) {
        if ([candidate isKindOfClass:[UIWindowScene class]] && candidate.activationState == UISceneActivationStateForegroundActive) {
            scene = (UIWindowScene *)candidate;
            break;
        }
    }
    if (!gDMGateWindow) {
        gDMGateWindow = scene ? [[UIWindow alloc] initWithWindowScene:scene] : [[UIWindow alloc] init];
        gDMGateWindow.windowLevel = UIWindowLevelAlert + 90; // debajo del mantenimiento (+100)
        gDMGateWindow.rootViewController = [DMGateViewController new];
    }
    DMGateViewController *vc = (DMGateViewController *)gDMGateWindow.rootViewController;
    vc.gateState = state;
    vc.gateMessage = message;
    [vc rebuild];
    [gDMGateWindow makeKeyAndVisible];
}

static void DMGateValidateKey(NSString *key, void (^done)(NSString * _Nullable status, NSString * _Nullable mode, NSString * _Nullable expires)) {
    key = [[key stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] uppercaseString];
    DMPostJSON(@"/rest/v1/rpc/validate_access_key", @{ @"k": key }, ^(id json) {
        NSDictionary *row = [json isKindOfClass:[NSArray class]] ? ((NSArray *)json).firstObject : ([json isKindOfClass:[NSDictionary class]] ? (NSDictionary *)json : nil);
        done(DMStr(row[@"status"]), DMStr(row[@"mode"]), DMStr(row[@"expires_at"]));
    });
}

static void DMGateBootstrap(void) {
    if (!DMRemoteConfigured() || gDMGateWindow) return;
    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    NSString *key = [d stringForKey:@"DMGateKey"];
    if (!key.length) {
        DMGateShow(DMGateStateLogin, nil);
        return;
    }
    DMGateValidateKey(key, ^(NSString *status, NSString *mode, NSString *expires) {
        if (expires.length) [d setObject:expires forKey:@"DMGateExpires"];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!status) return; // sin red: seguir offline con lo cacheado
            [d setObject:status forKey:@"DMGateStatus"];
            [d setObject:mode ?: @"both" forKey:@"DMGateMode"];
            if ([status isEqualToString:@"revoked"]) DMGateShow(DMGateStateRevoked, nil);
            else if ([status isEqualToString:@"frozen"]) DMGateShow(DMGateStateFrozen, nil);
            else if ([status isEqualToString:@"active"] && [mode isEqualToString:@"both"] && ![d stringForKey:@"DMSelectedMode"].length)
                DMGateShow(DMGateStateMode, nil);
            else if (![status isEqualToString:@"active"])
                DMGateShow(DMGateStateLogin, @"Key no válida o vencida.");
        });
    });
}

static BOOL DMPatchMatchesSelectedMode(WQPatchItem *item) {
    NSString *sel = [NSUserDefaults.standardUserDefaults stringForKey:@"DMSelectedMode"];
    if (!sel.length) return YES;
    for (NSDictionary *st in DMRemoteLoadState().allValues) {
        if (![st isKindOfClass:[NSDictionary class]]) continue;
        if (![DMStr(st[@"packageID"]) isEqualToString:item.packageID]) continue;
        NSString *m = DMStr(st[@"mode"]);
        if ([m isEqualToString:@"normal"] || [m isEqualToString:@"max"]) return [m isEqualToString:sel];
        break; // both/otro: ver por bundleIDs abajo
    }
    BOOL hasMax = NO;
    for (NSString *bid in item.bundleIdentifiers) {
        if ([bid.lowercaseString containsString:@"freefiremax"]) { hasMax = YES; break; }
    }
    if ([sel isEqualToString:@"max"]) return hasMax || item.bundleIdentifiers.count == 0;
    return !hasMax;
}

// Sincroniza cada vez que la app pasa a primer plano (sin tocar main.m).
@interface DMRemoteBootstrap : NSObject
@end

@implementation DMRemoteBootstrap
+ (void)load {
    DMApplyCachedMaintenance();
    [NSNotificationCenter.defaultCenter addObserverForName:UIApplicationDidBecomeActiveNotification
                                                    object:nil
                                                     queue:NSOperationQueue.mainQueue
                                                usingBlock:^(NSNotification *note) {
        (void)note;
        DMApplyCachedMaintenance();
        DMGateBootstrap();
        DMRemoteSync(NO);
    }];
}
@end

#pragma clang diagnostic pop
