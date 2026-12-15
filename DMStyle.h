//
//  DMStyle.h
//  Kit visual de DM Files: acento, tema, degradado, celdas de vidrio e iconos.
//  Requiere iOS 15+, UIKit y ARC.
//

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, DMTheme) { DMThemeSystem = 0, DMThemeLight = 1, DMThemeDark = 2 };

NSArray<UIColor *> *dm_accent_colors(void);
NSUInteger dm_accent_index(void);
void dm_set_accent_index(NSUInteger index);
UIColor *dm_accent_color(void);

DMTheme dm_theme(void);
void dm_set_theme(DMTheme theme);
BOOL dm_glass_enabled(void);
void dm_set_glass_enabled(BOOL on);
/// Iconos con su propio color; apagado = todos usan el acento.
BOOL dm_colored_icons(void);
void dm_set_colored_icons(BOOL on);
void dm_reset_appearance(void);

/// Aplica tema y acento a todas las ventanas. Llamar tras makeKeyAndVisible.
void dm_apply_appearance(UIWindow *_Nullable window);
void dm_style_table(UITableView *table);
void dm_style_cell(UITableViewCell *cell);

/// Icono 30x30, esquina 8, símbolo blanco de 15 pt semibold.
UIImage *dm_badge_image(NSString *symbol, UIColor *color);

/// Fondo degradado de DM; sigue el tintColor, así respeta el tema de la app.
UIView *dm_background_view(void);
UIImage *dm_telegram_icon(CGFloat side);
void dm_open_telegram(void);

/// Tarjeta hero: degradado del acento, esquina 28.
@interface DMHeroView : UIView
@end

/// Ajustes > Apariencia: tema, vidrio, iconos de color, color de acento.
@interface DMAppearanceViewController : UITableViewController
@end

NS_ASSUME_NONNULL_END
