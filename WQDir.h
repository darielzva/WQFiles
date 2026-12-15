//
//  WQDir.h
//  WQ Files folder browser interface
//

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

// Set when this folder browser was pushed as a route picker (the patch
// editor's "Buscar ruta"): tapping a file then delivers its path inside
// its app's data container instead of opening it.
@protocol WQPatchRoutePickerDelegate <NSObject>
- (void)patchRoutePickerDidSelectPath:(NSString *)relativePath bundleID:(NSString *)bundleID;
@end

@interface WQDirViewController : UITableViewController <UIDocumentPickerDelegate, UISearchResultsUpdating>
@property (nonatomic) BOOL readOnly;
@property (nonatomic, weak, nullable) id<WQPatchRoutePickerDelegate> patchRoutePickerDelegate;
- (instancetype)initWithPath:(NSString *)path title:(NSString *_Nullable)title;
@end

NS_ASSUME_NONNULL_END
