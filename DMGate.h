#import <UIKit/UIKit.h>
#import "WQPatch3105.h"

NS_ASSUME_NONNULL_BEGIN

// Pantalla de acceso (login/modo/bloqueos) + mantenimiento: ver DMGate.m.
// Mismo aspecto que LoginView/ModeSelectionView/RevokedAccessView/FrozenKeyView/MaintenanceView de testv2.
FOUNDATION_EXPORT NSString *const kDMRemotePatchesChanged;

NSString *DMSupabaseURL(void);
NSString *DMSupabaseAnon(void);
NSMutableURLRequest *DMSupabaseRequest(NSString *pathAndQuery);
void DMFetchJSON(NSString *pathAndQuery, void (^done)(id _Nullable json));
BOOL DMRemoteConfigured(void);
NSDictionary *DMRemoteLoadState(void);
void DMRemoteSaveState(NSDictionary *state);
void DMCacheMaintenance(BOOL on, NSString * _Nullable message);
void DMApplyCachedMaintenance(void);
void DMSetMaintenance(BOOL on, NSString * _Nullable message);
BOOL DMRemoteInMaintenance(NSString *packageID, NSString ** _Nullable message);
NSString * _Nullable DMRemoteBadge(NSString *packageID);
void DMRemoteSync(BOOL force);
void DMGateBootstrap(void);
BOOL DMPatchMatchesSelectedMode(WQPatchItem *item);

NS_ASSUME_NONNULL_END
