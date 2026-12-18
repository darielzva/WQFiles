#import <UIKit/UIKit.h>
#import "WQPatch3105.h"

// Valores por defecto si el Info.plist no trae DMSupabaseURL/DMSupabaseAnonKey.
#define DM_SUPABASE_URL    @"https://TU-PROYECTO.supabase.co"
#define DM_SUPABASE_ANON   @"TU_ANON_KEY"
#define DM_SUPABASE_BUCKET @"patches"

NS_ASSUME_NONNULL_BEGIN

// Pantalla de acceso (login/modo/bloqueos) + mantenimiento: ver DMGate.m.
// Mismo aspecto que LoginView/ModeSelectionView/RevokedAccessView/FrozenKeyView/MaintenanceView de testv2.
FOUNDATION_EXPORT NSString *const kDMRemotePatchesChanged;

NSString *DMSupabaseURL(void);
NSString *DMSupabaseAnon(void);
NSMutableURLRequest *DMSupabaseRequest(NSString *pathAndQuery);
void DMFetchJSON(NSString *pathAndQuery, void (^done)(id _Nullable json));
BOOL DMRemoteConfigured(void);
NSString * _Nullable DMStr(id _Nullable value);
NSDictionary *DMRemoteLoadState(void);
void DMRemoteSaveState(NSDictionary *state);
void DMCacheMaintenance(BOOL on, NSString * _Nullable message);
void DMApplyCachedMaintenance(void);
void DMSetMaintenance(BOOL on, NSString * _Nullable message);
BOOL DMRemoteInMaintenance(NSString * _Nonnull packageID, NSString * _Nullable * _Nullable message);
NSString * _Nullable DMRemoteBadge(NSString *packageID);
void DMRemoteSync(BOOL force);
void DMGateBootstrap(void);
BOOL DMPatchMatchesSelectedMode(WQPatchItem *item);

NS_ASSUME_NONNULL_END
