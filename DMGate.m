#import "DMGate.h"
#import "DMControlPanel.h"
#import "DMStyle.h"
#import <AVFoundation/AVFoundation.h>

NSString *const kDMRemotePatchesChanged = @"DMRemotePatchesChanged";

NSString *DMSupabaseURL(void) {
    NSString *v = [NSBundle.mainBundle.infoDictionary[@"DMSupabaseURL"] isKindOfClass:[NSString class]] ? NSBundle.mainBundle.infoDictionary[@"DMSupabaseURL"] : nil;
    return v.length ? v : DM_SUPABASE_URL;
}
NSString *DMSupabaseAnon(void) {
    NSString *v = [NSBundle.mainBundle.infoDictionary[@"DMSupabaseAnonKey"] isKindOfClass:[NSString class]] ? NSBundle.mainBundle.infoDictionary[@"DMSupabaseAnonKey"] : nil;
    return v.length ? v : DM_SUPABASE_ANON;
}

static NSString *const kDMRemoteStateKey = @"DMRemotePatchState";   // id remoto → {packageID, version, status, message}
static NSString *const kDMRemoteMaintCacheKey = @"DMRemoteMaintCache"; // {on, msg} ultimo estado conocido (pantalla al instante al abrir)

BOOL DMRemoteConfigured(void) {
    NSString *u = DMSupabaseURL();
    NSString *k = DMSupabaseAnon();
    return u.length > 0 && k.length > 0 && ![u containsString:@"TU-PROYECTO"] && ![k containsString:@"TU_ANON"];
}

NSString *DMStr(id value) {
    return [value isKindOfClass:[NSString class]] ? value : nil;
}

NSDictionary *DMRemoteLoadState(void) {
    return [NSUserDefaults.standardUserDefaults dictionaryForKey:kDMRemoteStateKey] ?: @{};
}

void DMRemoteSaveState(NSDictionary *state) {
    [NSUserDefaults.standardUserDefaults setObject:state forKey:kDMRemoteStateKey];
}



void DMCacheMaintenance(BOOL on, NSString *message) {
    [NSUserDefaults.standardUserDefaults setObject:@{ @"on": @(on), @"msg": message ?: @"" } forKey:kDMRemoteMaintCacheKey];
}

void DMApplyCachedMaintenance(void) {
    NSDictionary *c = [NSUserDefaults.standardUserDefaults dictionaryForKey:kDMRemoteMaintCacheKey];
    if ([c isKindOfClass:[NSDictionary class]]) DMSetMaintenance([c[@"on"] boolValue], DMStr(c[@"msg"]));
}

BOOL DMRemoteInMaintenance(NSString *packageID, NSString **message) {
    for (NSDictionary *st in DMRemoteLoadState().allValues) {
        if (![st isKindOfClass:[NSDictionary class]] || ![DMStr(st[@"packageID"]) isEqualToString:packageID]) continue;
        if (![DMStr(st[@"status"]) isEqualToString:@"maintenance"]) return NO;
        if (message) *message = DMStr(st[@"message"]);
        return YES;
    }
    return NO;
}

NSString *DMRemoteBadge(NSString *packageID) {
    for (NSDictionary *st in DMRemoteLoadState().allValues) {
        if (![st isKindOfClass:[NSDictionary class]] || ![DMStr(st[@"packageID"]) isEqualToString:packageID]) continue;
        return [DMStr(st[@"status"]) isEqualToString:@"maintenance"] ? @"🛠 En mantenimiento" : @"Oficial";
    }
    return nil;
}


NSMutableURLRequest *DMSupabaseRequest(NSString *pathAndQuery) {
    NSURL *url = [NSURL URLWithString:[DMSupabaseURL() stringByAppendingString:pathAndQuery]];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url
                                                           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                       timeoutInterval:12];
    [request setValue:DMSupabaseAnon() forHTTPHeaderField:@"apikey"];
    [request setValue:[@"Bearer " stringByAppendingString:DMSupabaseAnon()] forHTTPHeaderField:@"Authorization"];
    return request;
}

// `done` recibe el JSON (o nil si falló); se llama en un hilo de fondo.
void DMFetchJSON(NSString *pathAndQuery, void (^done)(id json)) {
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
        [glow.widthAnchor constraintEqualToConstant:320],
        [glow.heightAnchor constraintEqualToConstant:320],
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
        [ring.widthAnchor constraintEqualToConstant:110],
        [ring.heightAnchor constraintEqualToConstant:110],
        [icon.centerXAnchor constraintEqualToAnchor:ring.centerXAnchor],
        [icon.centerYAnchor constraintEqualToAnchor:ring.centerYAnchor],
        [icon.widthAnchor constraintEqualToConstant:44],
        [icon.heightAnchor constraintEqualToConstant:44],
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

void DMSetMaintenance(BOOL on, NSString *message) {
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
    if (!scene) return; // aun sin escena activa: se reintenta en el proximo DidBecomeActive (cache ya guardada)
    @try {
        UIWindow *window = [[UIWindow alloc] initWithWindowScene:scene];
        window.windowLevel = UIWindowLevelAlert + 100;
        DMMaintenanceViewController *vc = [DMMaintenanceViewController new];
        vc.message = text;
        window.rootViewController = vc;
        [window makeKeyAndVisible];
        gDMMaintenanceWindow = window;
    } @catch (NSException *e) { (void)e; }
}

#pragma mark Sincronización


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

static void DMGateEnterPanel(void);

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
        [[NSNotificationCenter defaultCenter] addObserverForName:AVPlayerItemDidPlayToEndTimeNotification object:player.currentItem queue:nil usingBlock:^(NSNotification *note) {
            (void)note;
            [player seekToTime:kCMTimeZero];
            [player play];
        }];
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
    if (!_scroll) return; // vista aun no cargada: viewDidLoad lo llamara con _scroll listo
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

    UIImage *grad = DMGradientImage(@[DMRedAccentBright(), DMRedAccent(), DMRedDeep()]);
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeCustom];
    [btn setBackgroundImage:grad forState:UIControlStateNormal];
    [btn setBackgroundImage:grad forState:UIControlStateDisabled];
    btn.layer.cornerRadius = 28;
    btn.clipsToBounds = YES;
    [btn.heightAnchor constraintEqualToConstant:56].active = YES;
    [btn setTitleColor:[UIColor.blackColor colorWithAlphaComponent:0.88] forState:UIControlStateNormal];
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
    [anim setValue:@[@-10, @10, @-8, @8, @0] forKey:@"values"];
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
        [giv.widthAnchor constraintEqualToConstant:img ? 48 : 24],
        [giv.heightAnchor constraintEqualToConstant:img ? 48 : 24],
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
    row.userInteractionEnabled = NO;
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
        [pill.heightAnchor constraintEqualToConstant:36],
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
        [ring.widthAnchor constraintEqualToConstant:120],
        [ring.heightAnchor constraintEqualToConstant:120],
    ]];
    UIImageView *iv = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:icon]];
    iv.tintColor = tint;
    iv.contentMode = UIViewContentModeScaleAspectFit;
    iv.translatesAutoresizingMaskIntoConstraints = NO;
    [box addSubview:iv];
    [NSLayoutConstraint activateConstraints:@[
        [iv.centerXAnchor constraintEqualToAnchor:box.centerXAnchor],
        [iv.centerYAnchor constraintEqualToAnchor:box.centerYAnchor],
        [iv.widthAnchor constraintEqualToConstant:50],
        [iv.heightAnchor constraintEqualToConstant:50],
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
            if ([status isEqualToString:@"notfound"]) {
                [d removeObjectForKey:@"DMGateKey"];
                self.gateMessage = @"Clave no encontrada";
                self.gateState = DMGateStateLogin;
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
                    DMGateEnterPanel();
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
    DMGateEnterPanel();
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
            if ([status isEqualToString:@"notfound"]) {
                [d removeObjectForKey:@"DMGateKey"];
                [d removeObjectForKey:@"DMGateStatus"];
                self.gateMessage = @"Clave no encontrada";
                self.gateState = DMGateStateLogin;
                [self rebuild];
                return;
            }
            [d setObject:status forKey:@"DMGateStatus"];
            [d setObject:mode ?: @"both" forKey:@"DMGateMode"];
            if ([status isEqualToString:@"active"]) {
                if ([mode isEqualToString:@"both"] && ![d stringForKey:@"DMSelectedMode"].length) {
                    self.gateMessage = nil; self.gateState = DMGateStateMode; [self rebuild];
                } else {
                    if (![d stringForKey:@"DMSelectedMode"].length && mode.length && ![mode isEqualToString:@"both"])
                        [d setObject:mode forKey:@"DMSelectedMode"];
                    DMGateEnterPanel();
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
    if (!scene) return; // sin escena activa aun: se reintenta en el proximo DidBecomeActive
    @try {
        if (!gDMGateWindow) {
            gDMGateWindow = [[UIWindow alloc] initWithWindowScene:scene];
            gDMGateWindow.windowLevel = UIWindowLevelAlert + 90; // debajo del mantenimiento (+100)
            gDMGateWindow.rootViewController = [DMGateViewController new];
        }
        DMGateViewController *vc = (DMGateViewController *)gDMGateWindow.rootViewController;
        vc.gateState = state;
        vc.gateMessage = message;
        if (vc.isViewLoaded) [vc rebuild]; // si aun no cargo, viewDidLoad reconstruye con este estado
        [gDMGateWindow makeKeyAndVisible];
    } @catch (NSException *e) { (void)e; gDMGateWindow = nil; }
}

// Como DMPostJSON pero tambien reporta el codigo HTTP (para distinguir
// "key no encontrada" (200 sin filas) de "sin red" (sin respuesta)).
static void DMPostJSON2(NSString *pathAndQuery, NSDictionary *body, void (^done)(id json, NSInteger httpStatus)) {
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
        done(json, status);
    }];
    [task resume];
}

static void DMGateValidateKey(NSString *key, void (^done)(NSString * _Nullable status, NSString * _Nullable mode, NSString * _Nullable expires)) {
    key = [[key stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] uppercaseString];
    DMPostJSON2(@"/rest/v1/rpc/validate_access_key", @{ @"k": key }, ^(id json, NSInteger http) {
        NSDictionary *row = [json isKindOfClass:[NSArray class]] ? ((NSArray *)json).firstObject : ([json isKindOfClass:[NSDictionary class]] ? (NSDictionary *)json : nil);
        if (!row && http == 200) { done(@"notfound", nil, nil); return; }
        if (!row) { done(nil, nil, nil); return; }
        done(DMStr(row[@"status"]), DMStr(row[@"mode"]), DMStr(row[@"expires_at"]));
    });
}

static void DMGateEnterPanel(void) {
    @try {
        UIWindow *mainWin = nil;
        for (UIScene *candidate in UIApplication.sharedApplication.connectedScenes) {
            if (![candidate isKindOfClass:[UIWindowScene class]]) continue;
            for (UIWindow *w in ((UIWindowScene *)candidate).windows) {
                if (w != gDMGateWindow && w.rootViewController) { mainWin = w; break; }
            }
            if (mainWin) break;
        }
        if (mainWin) {
            BOOL yaEsPanel = NO;
            if ([mainWin.rootViewController isKindOfClass:[UINavigationController class]]) {
                for (UIViewController *vc in ((UINavigationController *)mainWin.rootViewController).viewControllers) {
                    if ([vc isKindOfClass:[WQPatchesViewController class]]) yaEsPanel = YES;
                }
            }
            if (!yaEsPanel) {
                WQPatchesViewController *panel = [WQPatchesViewController new];
                NSString *sel = [NSUserDefaults.standardUserDefaults stringForKey:@"DMSelectedMode"];
                panel.title = [sel isEqualToString:@"max"] ? @"FREE FIRE MAX" : @"FREE FIRE TH";
                mainWin.rootViewController = [[UINavigationController alloc] initWithRootViewController:panel];
            }
        }
    } @catch (NSException *e) { (void)e; }
    DMGateDismiss();
}

void DMGateBootstrap(void) {
    if (!DMRemoteConfigured() || gDMGateWindow) return;
    NSUserDefaults *d = NSUserDefaults.standardUserDefaults;
    NSString *key = [d stringForKey:@"DMGateKey"];
    if (!key.length) {
        DMGateShow(DMGateStateLogin, nil);
        return;
    }
    // Con sesion cacheada valida entramos directo al panel (sin flash de la pantalla original);
    // la revalidacion de abajo bloquea si la key fue revocada/congelada/borrada.
    if ([[d stringForKey:@"DMGateStatus"] isEqualToString:@"active"] && [d stringForKey:@"DMSelectedMode"].length)
        DMGateEnterPanel();
    DMGateValidateKey(key, ^(NSString *status, NSString *mode, NSString *expires) {
        if (expires.length) [d setObject:expires forKey:@"DMGateExpires"];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!status) return; // sin red: seguir offline con lo cacheado
            if ([status isEqualToString:@"notfound"]) {
                [d removeObjectForKey:@"DMGateKey"];
                [d removeObjectForKey:@"DMGateStatus"];
                DMGateShow(DMGateStateLogin, @"Clave no encontrada");
                return;
            }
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

