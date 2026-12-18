#import "DMControlPanel.h"
#import "WQPatch3105.h"
#import "DMGate.h"
#import "DMStyle.h"
#import "WQUI.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

// Prototipo (definido en WQPatch3105.m)
NSString *WQPatchExportBaseName(NSString * _Nullable name, NSString *fallback);

// Interfaz minima del editor de parches (definido en WQPatch3105.m)
@interface WQPatchEditViewController : UITableViewController
@property (nonatomic, copy, nullable) void (^onSaved)(void);
- (instancetype)initWithPatch:(WQPatchItem *)patch rules:(NSArray<WQPatchRuleItem *> *)rules;
@end

// Copias locales de los helpers de estilo (tambien existen en WQPatch3105.m para sus pantallas)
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

// Interfaz minima del creador de parches (definido en WQPatch3105.m):
// el panel solo lo construye y le asigna onCreated/createAsDM/twoRules.
@interface WQCreatePatchViewController : UITableViewController
@property (nonatomic, copy, nullable) void (^onCreated)(NSURL * _Nullable dmURL);
@property (nonatomic) BOOL createAsDM;
@property (nonatomic) BOOL twoRules;
@end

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

