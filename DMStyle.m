//
//  DMStyle.m
//

#import "DMStyle.h"
#import <objc/runtime.h>

static NSString *const kDMThemePref  = @"DMStyleTheme";
static NSString *const kDMGlassPref  = @"DMStyleGlass";
static NSString *const kDMAccentPref = @"DMStyleAccent";
static const void *kDMGlassCellKey = &kDMGlassCellKey;

#pragma mark - Preferencias

NSArray<UIColor *> *dm_accent_colors(void)
{
    static NSArray<UIColor *> *colors;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        colors = @[
            [UIColor colorWithRed:0.04 green:0.52 blue:1.00 alpha:1],   // azul
            [UIColor colorWithRed:0.49 green:0.36 blue:1.00 alpha:1],   // violeta
            [UIColor colorWithRed:1.00 green:0.22 blue:0.37 alpha:1],   // rosa
            [UIColor colorWithRed:1.00 green:0.62 blue:0.04 alpha:1],   // naranja
            [UIColor colorWithRed:0.19 green:0.82 blue:0.35 alpha:1],   // verde
            [UIColor colorWithRed:0.25 green:0.78 blue:0.88 alpha:1],   // turquesa
            [UIColor colorWithRed:1.00 green:0.27 blue:0.23 alpha:1],   // rojo
            [UIColor colorWithRed:0.56 green:0.56 blue:0.58 alpha:1],   // grafito
        ];
    });
    return colors;
}

NSUInteger dm_accent_index(void)
{
    NSInteger v = [NSUserDefaults.standardUserDefaults integerForKey:kDMAccentPref];
    return (v >= 0 && (NSUInteger)v < dm_accent_colors().count) ? (NSUInteger)v : 0;
}
void dm_set_accent_index(NSUInteger index) { [NSUserDefaults.standardUserDefaults setInteger:(NSInteger)index forKey:kDMAccentPref]; }
UIColor *dm_accent_color(void) { return dm_accent_colors()[dm_accent_index()]; }

DMTheme dm_theme(void)
{
    NSInteger v = [NSUserDefaults.standardUserDefaults integerForKey:kDMThemePref];
    return (v >= 0 && v <= 2) ? (DMTheme)v : DMThemeSystem;
}
void dm_set_theme(DMTheme theme) { [NSUserDefaults.standardUserDefaults setInteger:theme forKey:kDMThemePref]; }

BOOL dm_glass_enabled(void)
{
    id v = [NSUserDefaults.standardUserDefaults objectForKey:kDMGlassPref];
    return v ? [v boolValue] : YES;
}
void dm_set_glass_enabled(BOOL on) { [NSUserDefaults.standardUserDefaults setBool:on forKey:kDMGlassPref]; }

void dm_reset_appearance(void)
{
    for (NSString *key in @[kDMThemePref, kDMGlassPref, kDMAccentPref])
        [NSUserDefaults.standardUserDefaults removeObjectForKey:key];
}

void dm_apply_appearance(UIWindow *window)
{
    NSMutableArray<UIWindow *> *windows = [NSMutableArray new];
    if (window) [windows addObject:window];
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) continue;
        for (UIWindow *w in ((UIWindowScene *)scene).windows)
            if (![windows containsObject:w]) [windows addObject:w];
    }
    DMTheme theme = dm_theme();
    UIUserInterfaceStyle style = theme == DMThemeLight ? UIUserInterfaceStyleLight
                               : theme == DMThemeDark ? UIUserInterfaceStyleDark
                               : UIUserInterfaceStyleUnspecified;
    for (UIWindow *w in windows) {
        w.overrideUserInterfaceStyle = style;
        w.tintColor = dm_accent_color();
    }
}

#pragma mark - Degradado y vidrio

@interface DMGradientView : UIView
@end

@implementation DMGradientView
+ (Class)layerClass { return CAGradientLayer.class; }
- (instancetype)initWithFrame:(CGRect)frame
{
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = UIColor.systemGroupedBackgroundColor;
        CAGradientLayer *gradient = (CAGradientLayer *)self.layer;
        gradient.locations = @[@0.0, @0.55, @1.0];
        gradient.startPoint = CGPointMake(0.15, 0.0);
        gradient.endPoint = CGPointMake(0.85, 1.0);
        [self dm_recolor];
    }
    return self;
}
- (void)dm_recolor
{
    UIColor *accent = [self.tintColor resolvedColorWithTraitCollection:self.traitCollection];
    ((CAGradientLayer *)self.layer).colors = @[(id)[accent colorWithAlphaComponent:0.42].CGColor,
                                               (id)[accent colorWithAlphaComponent:0.0].CGColor,
                                               (id)[accent colorWithAlphaComponent:0.24].CGColor];
}
- (void)tintColorDidChange { [super tintColorDidChange]; [self dm_recolor]; }
- (void)traitCollectionDidChange:(UITraitCollection *)previous { [super traitCollectionDidChange:previous]; [self dm_recolor]; }
@end

UIView *dm_background_view(void) { return [[DMGradientView alloc] initWithFrame:CGRectZero]; }

@implementation DMHeroView
+ (Class)layerClass { return CAGradientLayer.class; }
- (instancetype)initWithFrame:(CGRect)frame
{
    self = [super initWithFrame:frame];
    if (self) {
        self.layer.cornerRadius = 28;
        self.layer.cornerCurve = kCACornerCurveContinuous;
        self.clipsToBounds = YES;
        ((CAGradientLayer *)self.layer).startPoint = CGPointMake(0, 0);
        ((CAGradientLayer *)self.layer).endPoint = CGPointMake(1, 1);
        [self dm_recolor];
    }
    return self;
}
- (void)dm_recolor
{
    UIColor *accent = [self.tintColor resolvedColorWithTraitCollection:self.traitCollection];
    CGFloat hue = 0, sat = 0, bri = 0, alpha = 0;
    [accent getHue:&hue saturation:&sat brightness:&bri alpha:&alpha];
    UIColor *second = [UIColor colorWithHue:fmod(hue + 0.09, 1.0) saturation:MIN(1.0, sat * 0.9 + 0.1)
                                 brightness:bri * 0.78 alpha:1];
    ((CAGradientLayer *)self.layer).colors = @[(id)accent.CGColor, (id)second.CGColor];
}
- (void)tintColorDidChange { [super tintColorDidChange]; [self dm_recolor]; }
@end

void dm_style_table(UITableView *table)
{
    if (dm_glass_enabled()) table.backgroundView = [DMGradientView new];
    else if ([table.backgroundView isKindOfClass:DMGradientView.class]) table.backgroundView = nil;
}

void dm_style_cell(UITableViewCell *cell)
{
    if (!dm_glass_enabled()) {
        if (objc_getAssociatedObject(cell, kDMGlassCellKey)) {
            cell.configurationUpdateHandler = nil;
            cell.backgroundConfiguration = nil;
            objc_setAssociatedObject(cell, kDMGlassCellKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
        return;
    }
    objc_setAssociatedObject(cell, kDMGlassCellKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    cell.configurationUpdateHandler = ^(UITableViewCell *c, UICellConfigurationState *state) {
        UITableView *table = nil;
        for (UIView *view = c.superview; view; view = view.superview)
            if ([view isKindOfClass:UITableView.class]) { table = (UITableView *)view; break; }
        BOOL pressed = state.highlighted || state.selected;
        UIBackgroundConfiguration *base = table.style == UITableViewStylePlain
            ? [UIBackgroundConfiguration listPlainCellConfiguration]
            : [UIBackgroundConfiguration listGroupedCellConfiguration];
        UIBackgroundConfiguration *bg = [base updatedConfigurationForState:state];
        if (table && table.style == UITableViewStylePlain) {
            // Listas largas: relleno translúcido, sin blur por fila.
            bg.backgroundColor = pressed ? [UIColor.labelColor colorWithAlphaComponent:0.10]
                                         : [UIColor.systemBackgroundColor colorWithAlphaComponent:0.55];
        } else {
            bg.visualEffect = [UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemThinMaterial];
            bg.backgroundColor = pressed ? [UIColor.labelColor colorWithAlphaComponent:0.10] : UIColor.clearColor;
            bg.strokeColor = [UIColor.whiteColor colorWithAlphaComponent:0.28];
            bg.strokeWidth = 0.5;
        }
        c.backgroundConfiguration = bg;
    };
    [cell setNeedsUpdateConfiguration];
}

#pragma mark - Aplicación automática

static void dm_swizzle_did_move_to_window(Class cls, SEL replacement)
{
    SEL originalSelector = @selector(didMoveToWindow);
    Method original = class_getInstanceMethod(cls, originalSelector);
    Method swizzled = class_getInstanceMethod(cls, replacement);
    if (class_addMethod(cls, originalSelector, method_getImplementation(swizzled), method_getTypeEncoding(swizzled)))
        class_replaceMethod(cls, replacement, method_getImplementation(original), method_getTypeEncoding(original));
    else
        method_exchangeImplementations(original, swizzled);
}

@implementation UITableViewCell (DMStyle)
+ (void)load
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{ dm_swizzle_did_move_to_window(UITableViewCell.class, @selector(dm_cellDidMoveToWindow)); });
}
- (void)dm_cellDidMoveToWindow
{
    [self dm_cellDidMoveToWindow];
    if (!self.window || self.backgroundView) return;
    BOOL ours = objc_getAssociatedObject(self, kDMGlassCellKey) != nil;
    if (self.configurationUpdateHandler && !ours) return;
    if (!dm_glass_enabled() && !ours) return;
    dm_style_cell(self);
}
@end

@implementation UITableView (DMStyle)
+ (void)load
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{ dm_swizzle_did_move_to_window(UITableView.class, @selector(dm_tableDidMoveToWindow)); });
}
- (void)dm_tableDidMoveToWindow
{
    [self dm_tableDidMoveToWindow];
    if (!self.window) return;
    UIView *current = self.backgroundView;
    if (current && ![current isKindOfClass:DMGradientView.class]) return;
    dm_style_table(self);
}
@end

#pragma mark - Iconos

UIImage *dm_badge_image(NSString *symbol, UIColor *color)
{
    static NSCache<NSString *, UIImage *> *cache;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ cache = [NSCache new]; });
    NSString *key = [NSString stringWithFormat:@"%@|%@|%ld", symbol, color.description,
                     (long)UITraitCollection.currentTraitCollection.userInterfaceStyle];
    UIImage *hit = [cache objectForKey:key];
    if (hit) return hit;
    const CGFloat side = 30;
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:CGSizeMake(side, side)];
    UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *__unused ctx) {
        [color setFill];
        [[UIBezierPath bezierPathWithRoundedRect:CGRectMake(0, 0, side, side) cornerRadius:8] fill];
        UIImageSymbolConfiguration *cfg = [UIImageSymbolConfiguration configurationWithPointSize:15 weight:UIImageSymbolWeightSemibold];
        UIImage *glyph = [[UIImage systemImageNamed:symbol withConfiguration:cfg]
                          imageWithTintColor:UIColor.whiteColor renderingMode:UIImageRenderingModeAlwaysOriginal];
        [glyph drawInRect:CGRectMake((side - glyph.size.width) / 2, (side - glyph.size.height) / 2,
                                     glyph.size.width, glyph.size.height)];
    }];
    [cache setObject:image forKey:key];
    return image;
}

#pragma mark - Telegram

void dm_open_telegram(void)
{
    [UIApplication.sharedApplication openURL:[NSURL URLWithString:@"https://t.me/didierxit7"] options:@{} completionHandler:nil];
}

UIImage *dm_telegram_icon(CGFloat side)
{
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:CGSizeMake(side, side)];
    UIImage *image = [renderer imageWithActions:^(UIGraphicsImageRendererContext *__unused ctx) {
        UIColor *blue = [UIColor colorWithRed:0.133 green:0.620 blue:0.851 alpha:1];
        [blue setFill];
        [[UIBezierPath bezierPathWithOvalInRect:CGRectMake(0, 0, side, side)] fill];
        UIBezierPath *plane = [UIBezierPath bezierPath];
        [plane moveToPoint:CGPointMake(0.78 * side, 0.27 * side)];
        [plane addLineToPoint:CGPointMake(0.21 * side, 0.49 * side)];
        [plane addLineToPoint:CGPointMake(0.35 * side, 0.57 * side)];
        [plane addLineToPoint:CGPointMake(0.41 * side, 0.75 * side)];
        [plane addLineToPoint:CGPointMake(0.50 * side, 0.64 * side)];
        [plane addLineToPoint:CGPointMake(0.64 * side, 0.73 * side)];
        [plane closePath];
        [UIColor.whiteColor setFill];
        [plane fill];
        UIBezierPath *fold = [UIBezierPath bezierPath];
        [fold moveToPoint:CGPointMake(0.35 * side, 0.57 * side)];
        [fold addLineToPoint:CGPointMake(0.70 * side, 0.38 * side)];
        fold.lineWidth = MAX(1, side * 0.035);
        [blue setStroke];
        [fold stroke];
    }];
    return [image imageWithRenderingMode:UIImageRenderingModeAlwaysOriginal];
}

#pragma mark - Marca en textos localizados

@implementation NSBundle (DMBrand)
+ (void)load
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        method_exchangeImplementations(class_getInstanceMethod(self, @selector(localizedStringForKey:value:table:)),
                                       class_getInstanceMethod(self, @selector(dm_localizedStringForKey:value:table:)));
    });
}
- (NSString *)dm_localizedStringForKey:(NSString *)key value:(NSString *)value table:(NSString *)table
{
    NSString *text = [self dm_localizedStringForKey:key value:value table:table];
    if ([text containsString:@"kolbicz"]) return text;   // los créditos del autor se conservan
    return [text stringByReplacingOccurrencesOfString:@"WQ Files" withString:@"DMFILES"];
}
@end
