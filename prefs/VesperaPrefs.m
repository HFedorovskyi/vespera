#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <unistd.h>

#define NSSTR(s) [NSString stringWithUTF8String:(s)]
#define NSBOOL(b) [NSNumber numberWithBool:(b)]

@interface UIImage (SNPrefsIcon)
+ (UIImage *)_applicationIconImageForBundleIdentifier:(NSString *)bundleIdentifier
                                               format:(int)format
                                                scale:(CGFloat)scale;
@end

static NSString *sn_prefs_plist_path(void) {
    if (access("/var/jb/var/mobile/Library/Preferences", W_OK) == 0 ||
        access("/var/jb/usr/lib", F_OK) == 0) {
        return NSSTR("/var/jb/var/mobile/Library/Preferences/me.fedorovskyi.vespera.plist");
    }
    return NSSTR("/var/mobile/Library/Preferences/me.fedorovskyi.vespera.plist");
}

static NSMutableDictionary *sn_load_prefs(void) {
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:sn_prefs_plist_path()];
    NSMutableDictionary *m = d ? [d mutableCopy] : [NSMutableDictionary dictionary];
    if (![m objectForKey:NSSTR("enabled")]) [m setObject:NSBOOL(YES) forKey:NSSTR("enabled")];
    if (![m objectForKey:NSSTR("sk1Enabled")]) [m setObject:NSBOOL(YES) forKey:NSSTR("sk1Enabled")];
    if (![m objectForKey:NSSTR("sk2Enabled")]) [m setObject:NSBOOL(YES) forKey:NSSTR("sk2Enabled")];
    if (![m objectForKey:NSSTR("receiptsEnabled")]) [m setObject:NSBOOL(YES) forKey:NSSTR("receiptsEnabled")];
    if (![m objectForKey:NSSTR("stealthMode")]) [m setObject:NSBOOL(YES) forKey:NSSTR("stealthMode")];
    if (![[m objectForKey:NSSTR("apps")] isKindOfClass:[NSArray class]]) {
        [m setObject:[NSArray array] forKey:NSSTR("apps")];
    }
    if (![[m objectForKey:NSSTR("appOverrides")] isKindOfClass:[NSDictionary class]]) {
        [m setObject:[NSDictionary dictionary] forKey:NSSTR("appOverrides")];
    }
    if (![[m objectForKey:NSSTR("resetApps")] isKindOfClass:[NSDictionary class]]) {
        [m setObject:[NSDictionary dictionary] forKey:NSSTR("resetApps")];
    }
    return m;
}

static void sn_save_prefs(NSDictionary *d) {
    if (!d) return;
    [d writeToFile:sn_prefs_plist_path() atomically:YES];
    CFStringRef appId = CFStringCreateWithCString(kCFAllocatorDefault, "me.fedorovskyi.vespera", kCFStringEncodingUTF8);
    if (appId) {
        CFPreferencesAppSynchronize(appId);
        CFRelease(appId);
    }
}

static NSInteger sn_app_compare(id a, id b, void *ctx) {
    (void)ctx;
    NSDictionary *da = (NSDictionary *)a;
    NSDictionary *db = (NSDictionary *)b;
    NSString *na = [da objectForKey:NSSTR("name")];
    NSString *nb = [db objectForKey:NSSTR("name")];
    return [na localizedCaseInsensitiveCompare:nb];
}

static void sn_show_alert(UIViewController *vc, NSString *title, NSString *msg) {
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:title
                                                                message:msg
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:NSSTR("OK") style:UIAlertActionStyleDefault handler:nil]];
    [vc presentViewController:ac animated:YES completion:nil];
}

static BOOL sn_try_remove_app_container_files(NSString *bid) {
    if (!bid || bid.length == 0) return NO;
    Class proxyCls = objc_getClass("LSApplicationProxy");
    SEL getSel = sel_registerName("applicationProxyForIdentifier:");
    if (!proxyCls || ![proxyCls respondsToSelector:getSel]) return NO;
    id proxy = ((id (*)(id, SEL, id))objc_msgSend)(proxyCls, getSel, bid);
    SEL urlSel = sel_registerName("dataContainerURL");
    if (!proxy || ![proxy respondsToSelector:urlSel]) return NO;
    NSURL *dataURL = ((id (*)(id, SEL))objc_msgSend)(proxy, urlSel);
    if (!dataURL || ![dataURL isKindOfClass:[NSURL class]]) return NO;

    NSString *skDir = [[dataURL path] stringByAppendingPathComponent:NSSTR("Library/Application Support/StoreKit")];
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL removedAny = NO;
    NSArray<NSString *> *names = [NSArray arrayWithObjects:
        NSSTR("vsp_purchases.plist"),
        NSSTR("vsp_receipt"),
        NSSTR("vsp_guard.plist"),
        nil];
    for (NSString *nm in names) {
        NSString *fp = [skDir stringByAppendingPathComponent:nm];
        if ([fm fileExistsAtPath:fp] && [fm removeItemAtPath:fp error:nil]) {
            removedAny = YES;
        }
    }
    return removedAny;
}

static const char kRootSpecsKey;
static const char kAppAllListKey;
static const char kAppFilteredListKey;
static const char kAppSelectedKey;
static const char kAppOverridesKey;
static const char kAppSearchBarKey;
static const char kAppTableViewKey;
static const char kAppSpinnerKey;
static const char kAppEmptyLabelKey;
static const char kAppLoadingKey;
static const char kSwitchBidKey;
static const char kDetailBidKey;
static const char kDetailNameKey;
static const char kDetailSwitchKey;
static const char kDetailTableViewKey;

typedef struct {
    const char *label;
    const char *key;
    bool def_val;
} vsp_override_item_t;

static const vsp_override_item_t kOverrideItems[] = {
    { "StoreKit 1 Bypass", "sk1Enabled", true },
    { "StoreKit 2 Bypass", "sk2Enabled", true },
    { "Local PKCS#7 + SDKs", "receiptsEnabled", true },
    { "0.00 Price Display", "zeroPrice", false },
    { "Sideloaded Products Fix", "sideloadFix", false },
    { "Stealth Mode", "stealthMode", true },
};
static const NSInteger kOverrideCount = (NSInteger)(sizeof(kOverrideItems) / sizeof(kOverrideItems[0]));

/* ---- Per-App Detail Controller ---- */

static NSInteger detail_num_sections(id self, SEL _cmd, UITableView *tv) {
    (void)_cmd;
    (void)tv;
    NSString *bid = objc_getAssociatedObject(self, &kDetailBidKey);
    NSDictionary *p = sn_load_prefs();
    NSDictionary *allOv = [p objectForKey:NSSTR("appOverrides")];
    NSDictionary *ov = [allOv objectForKey:bid];
    BOOL custom = ([ov isKindOfClass:[NSDictionary class]] && [[ov objectForKey:NSSTR("customEnabled")] boolValue]);
    return custom ? 3 : 2;
}

static NSInteger detail_num_rows(id self, SEL _cmd, UITableView *tv, NSInteger sec) {
    (void)_cmd;
    (void)tv;
    NSString *bid = objc_getAssociatedObject(self, &kDetailBidKey);
    NSDictionary *p = sn_load_prefs();
    NSDictionary *allOv = [p objectForKey:NSSTR("appOverrides")];
    NSDictionary *ov = [allOv objectForKey:bid];
    BOOL custom = ([ov isKindOfClass:[NSDictionary class]] && [[ov objectForKey:NSSTR("customEnabled")] boolValue]);
    if (sec == 0) return 2;
    if (custom && sec == 1) return kOverrideCount;
    return 1;
}

static NSString *detail_section_title(id self, SEL _cmd, UITableView *tv, NSInteger sec) {
    (void)_cmd;
    (void)tv;
    NSString *bid = objc_getAssociatedObject(self, &kDetailBidKey);
    NSDictionary *p = sn_load_prefs();
    NSDictionary *allOv = [p objectForKey:NSSTR("appOverrides")];
    NSDictionary *ov = [allOv objectForKey:bid];
    BOOL custom = ([ov isKindOfClass:[NSDictionary class]] && [[ov objectForKey:NSSTR("customEnabled")] boolValue]);
    if (sec == 0) return NSSTR("App Status");
    if (custom && sec == 1) return NSSTR("Per-App Overrides");
    return NSSTR("Storage & Recovery");
}

static void detail_switch_changed(id self, SEL _cmd, UISwitch *sw) {
    (void)_cmd;
    NSString *bid = objc_getAssociatedObject(self, &kDetailBidKey);
    NSString *key = objc_getAssociatedObject(sw, &kDetailSwitchKey);
    if (!bid || !key) return;

    NSMutableDictionary *p = sn_load_prefs();
    if ([key isEqualToString:NSSTR("__app_enabled")]) {
        NSArray *existingApps = [p objectForKey:NSSTR("apps")];
        NSMutableSet *apps = [NSMutableSet setWithArray:existingApps ? existingApps : [NSArray array]];
        if (sw.isOn) [apps addObject:bid];
        else [apps removeObject:bid];
        [p setObject:[[apps allObjects] sortedArrayUsingSelector:@selector(compare:)] forKey:NSSTR("apps")];
        sn_save_prefs(p);
        [[NSNotificationCenter defaultCenter] postNotificationName:NSSTR("VesperaAppsDidChange") object:nil];
        return;
    }

    NSDictionary *existingOvMap = [p objectForKey:NSSTR("appOverrides")];
    NSMutableDictionary *overrides = existingOvMap ? [existingOvMap mutableCopy] : [NSMutableDictionary dictionary];
    NSDictionary *curOv = [overrides objectForKey:bid];
    NSMutableDictionary *ov = [curOv isKindOfClass:[NSDictionary class]]
        ? [curOv mutableCopy]
        : [NSMutableDictionary dictionary];

    if ([key isEqualToString:NSSTR("customEnabled")]) {
        [ov setObject:NSBOOL(sw.isOn) forKey:NSSTR("customEnabled")];
        if (sw.isOn) {
            for (NSInteger i = 0; i < kOverrideCount; i++) {
                NSString *ok = NSSTR(kOverrideItems[i].key);
                if (![ov objectForKey:ok]) {
                    id gval = [p objectForKey:ok];
                    [ov setObject:(gval ? gval : NSBOOL(kOverrideItems[i].def_val)) forKey:ok];
                }
            }
        }
        [overrides setObject:ov forKey:bid];
        [p setObject:overrides forKey:NSSTR("appOverrides")];
        sn_save_prefs(p);
        UITableView *tv = objc_getAssociatedObject(self, &kDetailTableViewKey);
        if ([tv isKindOfClass:[UITableView class]]) [tv reloadData];
        return;
    }

    [ov setObject:NSBOOL(sw.isOn) forKey:key];
    [overrides setObject:ov forKey:bid];
    [p setObject:overrides forKey:NSSTR("appOverrides")];
    sn_save_prefs(p);
}

static UITableViewCell *detail_cell(id self, SEL _cmd, UITableView *tv, NSIndexPath *ip) {
    (void)_cmd;
    NSString *bid = objc_getAssociatedObject(self, &kDetailBidKey);
    NSDictionary *p = sn_load_prefs();
    NSArray *apps = [p objectForKey:NSSTR("apps")];
    if (![apps isKindOfClass:[NSArray class]]) apps = [NSArray array];
    NSDictionary *allOv = [p objectForKey:NSSTR("appOverrides")];
    NSDictionary *rawOv = [allOv objectForKey:bid];
    NSDictionary *ov = [rawOv isKindOfClass:[NSDictionary class]] ? rawOv : [NSDictionary dictionary];
    BOOL custom = [[ov objectForKey:NSSTR("customEnabled")] boolValue];

    if (ip.section == 0 || (custom && ip.section == 1)) {
        UITableViewCell *cell = [tv dequeueReusableCellWithIdentifier:NSSTR("VSPDetailSwitch")];
        if (!cell) {
            cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:NSSTR("VSPDetailSwitch")];
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
        }
        UISwitch *sw = [[UISwitch alloc] init];
        NSString *key = nil;
        BOOL isOn = NO;
        if (ip.section == 0 && ip.row == 0) {
            cell.textLabel.text = NSSTR("Enable Vespera for This App");
            key = NSSTR("__app_enabled");
            isOn = [apps containsObject:bid];
        } else if (ip.section == 0 && ip.row == 1) {
            cell.textLabel.text = NSSTR("Use Custom Overrides");
            key = NSSTR("customEnabled");
            isOn = custom;
        } else {
            const vsp_override_item_t *it = &kOverrideItems[ip.row];
            cell.textLabel.text = NSSTR(it->label);
            key = NSSTR(it->key);
            id v = [ov objectForKey:key];
            if (!v) v = [p objectForKey:key];
            isOn = v ? [v boolValue] : it->def_val;
        }
        sw.on = isOn;
        objc_setAssociatedObject(sw, &kDetailSwitchKey, key, OBJC_ASSOCIATION_COPY_NONATOMIC);
        [sw addTarget:self action:@selector(onDetailSwitchChanged:) forControlEvents:UIControlEventValueChanged];
        cell.accessoryView = sw;
        return cell;
    }

    UITableViewCell *btn = [tv dequeueReusableCellWithIdentifier:NSSTR("VSPDetailBtn")];
    if (!btn) {
        btn = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:NSSTR("VSPDetailBtn")];
    }
    btn.textLabel.text = NSSTR("Reset Saved Purchases & Crash Guard");
    btn.textLabel.textColor = [UIColor systemRedColor];
    btn.textLabel.textAlignment = NSTextAlignmentCenter;
    btn.accessoryView = nil;
    return btn;
}

static void detail_did_select(id self, SEL _cmd, UITableView *tv, NSIndexPath *ip) {
    (void)_cmd;
    [tv deselectRowAtIndexPath:ip animated:YES];
    NSString *bid = objc_getAssociatedObject(self, &kDetailBidKey);
    NSDictionary *p = sn_load_prefs();
    NSDictionary *allOv = [p objectForKey:NSSTR("appOverrides")];
    NSDictionary *rawOv = [allOv objectForKey:bid];
    NSDictionary *ov = [rawOv isKindOfClass:[NSDictionary class]] ? rawOv : [NSDictionary dictionary];
    BOOL custom = [[ov objectForKey:NSSTR("customEnabled")] boolValue];
    NSInteger resetSec = custom ? 2 : 1;
    if (ip.section != resetSec || !bid) return;

    NSMutableDictionary *mp = sn_load_prefs();
    NSDictionary *existingReset = [mp objectForKey:NSSTR("resetApps")];
    NSMutableDictionary *resetApps = existingReset ? [existingReset mutableCopy] : [NSMutableDictionary dictionary];
    [resetApps setObject:[NSNumber numberWithDouble:[[NSDate date] timeIntervalSince1970]] forKey:bid];
    [mp setObject:resetApps forKey:NSSTR("resetApps")];
    sn_save_prefs(mp);

    BOOL direct = sn_try_remove_app_container_files(bid);
    sn_show_alert((UIViewController *)self,
                  NSSTR("Reset Scheduled"),
                  direct
                      ? NSSTR("Saved purchases, receipt, and crash guard were removed. Relaunch the app.")
                      : NSSTR("Saved purchases and crash guard will be cleared on the app's next launch."));
}

static void detail_view_did_load(id self, SEL _cmd) {
    struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, _cmd);

    UIViewController *vc = (UIViewController *)self;
    NSString *nm = objc_getAssociatedObject(self, &kDetailNameKey);
    NSString *bid = objc_getAssociatedObject(self, &kDetailBidKey);
    vc.title = (nm && nm.length > 0) ? nm : (bid ? bid : NSSTR("App"));
    vc.view.backgroundColor = [UIColor systemGroupedBackgroundColor];

    UITableView *tv = [[UITableView alloc] initWithFrame:CGRectMake(0.0, 0.0, 0.0, 0.0) style:UITableViewStyleInsetGrouped];
    tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.dataSource = (id<UITableViewDataSource>)vc;
    tv.delegate = (id<UITableViewDelegate>)vc;
    [vc.view addSubview:tv];

    [NSLayoutConstraint activateConstraints:[NSArray arrayWithObjects:
        [tv.topAnchor constraintEqualToAnchor:vc.view.topAnchor],
        [tv.leadingAnchor constraintEqualToAnchor:vc.view.leadingAnchor],
        [tv.trailingAnchor constraintEqualToAnchor:vc.view.trailingAnchor],
        [tv.bottomAnchor constraintEqualToAnchor:vc.view.bottomAnchor],
        nil]];

    objc_setAssociatedObject(vc, &kDetailTableViewKey, tv, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

/* ---- Installed User Apps Picker (with Pinned UISearchBar + Async Load) ---- */

static NSArray *sn_fetch_installed_apps(void) {
    NSMutableArray *items = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    Class wsCls = objc_getClass("LSApplicationWorkspace");
    SEL defSel = sel_registerName("defaultWorkspace");
    if (wsCls && [wsCls respondsToSelector:defSel]) {
        id ws = ((id (*)(id, SEL))objc_msgSend)(wsCls, defSel);
        SEL allSel = sel_registerName("allInstalledApplications");
        if (ws && [ws respondsToSelector:allSel]) {
            NSArray *apps = ((id (*)(id, SEL))objc_msgSend)(ws, allSel);
            for (id proxy in apps) {
                SEL typeSel = sel_registerName("applicationType");
                SEL bidSel = sel_registerName("applicationIdentifier");
                SEL nameSel = sel_registerName("localizedName");
                NSString *atype = [proxy respondsToSelector:typeSel] ? ((id (*)(id, SEL))objc_msgSend)(proxy, typeSel) : nil;
                NSString *bid = [proxy respondsToSelector:bidSel] ? ((id (*)(id, SEL))objc_msgSend)(proxy, bidSel) : nil;
                NSString *name = [proxy respondsToSelector:nameSel] ? ((id (*)(id, SEL))objc_msgSend)(proxy, nameSel) : nil;
                if (!bid || bid.length == 0) continue;
                if (atype && ![atype isEqualToString:NSSTR("User")]) continue;
                if ([bid hasPrefix:NSSTR("com.apple.")]) continue;
                if ([seen containsObject:bid]) continue;
                [seen addObject:bid];
                NSDictionary *entry = [NSDictionary dictionaryWithObjectsAndKeys:
                    bid, NSSTR("bid"),
                    (name && name.length > 0) ? name : bid, NSSTR("name"),
                    nil];
                [items addObject:entry];
            }
        }
    }
    [items sortUsingFunction:sn_app_compare context:NULL];
    return items;
}

static void sn_app_refresh_prefs_cache(id self) {
    NSMutableDictionary *p = sn_load_prefs();
    NSArray *apps = [p objectForKey:NSSTR("apps")];
    NSMutableSet *sel = [NSMutableSet setWithArray:[apps isKindOfClass:[NSArray class]] ? apps : [NSArray array]];
    NSDictionary *ov = [p objectForKey:NSSTR("appOverrides")];
    objc_setAssociatedObject(self, &kAppSelectedKey, sel, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(self, &kAppOverridesKey,
                             [ov isKindOfClass:[NSDictionary class]] ? ov : [NSDictionary dictionary],
                             OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static void sn_app_apply_filter(id self) {
    NSArray *allItems = objc_getAssociatedObject(self, &kAppAllListKey);
    if (!allItems) allItems = [NSArray array];
    UISearchBar *sb = objc_getAssociatedObject(self, &kAppSearchBarKey);
    NSString *rawText = (sb && sb.text) ? sb.text : NSSTR("");
    NSString *query = [rawText stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];

    NSMutableArray *filtered = [NSMutableArray array];
    if (query.length == 0) {
        [filtered addObjectsFromArray:allItems];
    } else {
        for (NSDictionary *row in allItems) {
            NSString *nm = [row objectForKey:NSSTR("name")];
            NSString *bid = [row objectForKey:NSSTR("bid")];
            if (!nm) nm = NSSTR("");
            if (!bid) bid = NSSTR("");
            if ([nm localizedCaseInsensitiveContainsString:query] ||
                [bid localizedCaseInsensitiveContainsString:query]) {
                [filtered addObject:row];
            }
        }
    }
    objc_setAssociatedObject(self, &kAppFilteredListKey, filtered, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

    UILabel *emptyLbl = objc_getAssociatedObject(self, &kAppEmptyLabelKey);
    BOOL isLoading = [objc_getAssociatedObject(self, &kAppLoadingKey) boolValue];
    if (emptyLbl) {
        emptyLbl.hidden = (filtered.count > 0 || isLoading);
        if (query.length > 0) {
            emptyLbl.text = NSSTR("No matching applications");
        } else {
            emptyLbl.text = NSSTR("No user applications found");
        }
    }

    UITableView *tv = objc_getAssociatedObject(self, &kAppTableViewKey);
    if ([tv isKindOfClass:[UITableView class]]) [tv reloadData];
}

typedef struct {
    void *vcRef;
    void *itemsRef;
} sn_apps_done_ctx_t;

static void sn_app_bg_finish(void *raw) {
    sn_apps_done_ctx_t *done = (sn_apps_done_ctx_t *)raw;
    if (!done) return;
    id self = (__bridge_transfer id)done->vcRef;
    NSArray *items = (__bridge_transfer NSArray *)done->itemsRef;
    free(done);
    if (!self) return;

    objc_setAssociatedObject(self, &kAppLoadingKey, NSBOOL(NO), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    UIActivityIndicatorView *spin = objc_getAssociatedObject(self, &kAppSpinnerKey);
    [spin stopAnimating];

    sn_app_refresh_prefs_cache(self);
    objc_setAssociatedObject(self, &kAppAllListKey, items ? items : [NSArray array], OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    sn_app_apply_filter(self);
}

static void sn_app_bg_load(void *raw) {
    void *vcRef = raw;
    NSArray *items = sn_fetch_installed_apps();
    sn_apps_done_ctx_t *done = (sn_apps_done_ctx_t *)malloc(sizeof(sn_apps_done_ctx_t));
    if (!done) {
        id dropped = (__bridge_transfer id)vcRef;
        (void)dropped;
        return;
    }
    done->vcRef = vcRef;
    done->itemsRef = (void *)CFBridgingRetain(items);
    dispatch_async_f(dispatch_get_main_queue(), done, sn_app_bg_finish);
}

static void sn_app_start_load(id self) {
    if ([objc_getAssociatedObject(self, &kAppLoadingKey) boolValue]) return;
    objc_setAssociatedObject(self, &kAppLoadingKey, NSBOOL(YES), OBJC_ASSOCIATION_RETAIN_NONATOMIC);

    UIActivityIndicatorView *spin = objc_getAssociatedObject(self, &kAppSpinnerKey);
    NSArray *existing = objc_getAssociatedObject(self, &kAppAllListKey);
    if (!existing || existing.count == 0) {
        [spin startAnimating];
    }

    void *vcRef = (void *)CFBridgingRetain(self);
    dispatch_async_f(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), vcRef, sn_app_bg_load);
}

static void sn_app_search_changed(id self, SEL _cmd, UISearchBar *searchBar, NSString *searchText) {
    (void)_cmd;
    (void)searchBar;
    (void)searchText;
    sn_app_apply_filter(self);
}

static void sn_app_search_clicked(id self, SEL _cmd, UISearchBar *searchBar) {
    (void)self;
    (void)_cmd;
    [searchBar resignFirstResponder];
}

static void sn_app_switch_changed(id self, SEL _cmd, UISwitch *sw) {
    (void)_cmd;
    NSString *bid = objc_getAssociatedObject(sw, &kSwitchBidKey);
    if (!bid || bid.length == 0) return;
    NSMutableSet *sel = objc_getAssociatedObject(self, &kAppSelectedKey);
    if (!sel) {
        sel = [NSMutableSet set];
        objc_setAssociatedObject(self, &kAppSelectedKey, sel, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    if (sw.isOn) [sel addObject:bid];
    else [sel removeObject:bid];
    NSMutableDictionary *p = sn_load_prefs();
    [p setObject:[[sel allObjects] sortedArrayUsingSelector:@selector(compare:)] forKey:NSSTR("apps")];
    sn_save_prefs(p);
    [[NSNotificationCenter defaultCenter] postNotificationName:NSSTR("VesperaAppsDidChange") object:nil];
}

static void sn_app_dismiss(id self, SEL _cmd) {
    (void)_cmd;
    [(UIViewController *)self dismissViewControllerAnimated:YES completion:nil];
}

static void sn_app_view_did_load(id self, SEL _cmd) {
    struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, _cmd);

    UIViewController *vc = (UIViewController *)self;
    vc.title = NSSTR("Target Apps");
    vc.view.backgroundColor = [UIColor systemGroupedBackgroundColor];
    vc.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                             target:vc
                             action:@selector(dismissPicker)];

    UISearchBar *sb = [[UISearchBar alloc] init];
    sb.translatesAutoresizingMaskIntoConstraints = NO;
    sb.searchBarStyle = UISearchBarStyleMinimal;
    sb.placeholder = NSSTR("Search name or bundle ID");
    sb.autocapitalizationType = UITextAutocapitalizationTypeNone;
    sb.autocorrectionType = UITextAutocorrectionTypeNo;
    sb.returnKeyType = UIReturnKeyDone;
    sb.delegate = (id<UISearchBarDelegate>)vc;
    [vc.view addSubview:sb];

    UITableView *tv = [[UITableView alloc] initWithFrame:CGRectMake(0.0, 0.0, 0.0, 0.0) style:UITableViewStyleInsetGrouped];
    tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.dataSource = (id<UITableViewDataSource>)vc;
    tv.delegate = (id<UITableViewDelegate>)vc;
    tv.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;
    [vc.view addSubview:tv];

    UIActivityIndicatorView *spin = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    spin.translatesAutoresizingMaskIntoConstraints = NO;
    spin.hidesWhenStopped = YES;
    [vc.view addSubview:spin];

    UILabel *emptyLbl = [[UILabel alloc] init];
    emptyLbl.translatesAutoresizingMaskIntoConstraints = NO;
    emptyLbl.font = [UIFont systemFontOfSize:15.0 weight:UIFontWeightMedium];
    emptyLbl.textColor = [UIColor secondaryLabelColor];
    emptyLbl.textAlignment = NSTextAlignmentCenter;
    emptyLbl.hidden = YES;
    [vc.view addSubview:emptyLbl];

    UILayoutGuide *safe = vc.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:[NSArray arrayWithObjects:
        [sb.topAnchor constraintEqualToAnchor:safe.topAnchor constant:2.0],
        [sb.leadingAnchor constraintEqualToAnchor:vc.view.leadingAnchor constant:8.0],
        [sb.trailingAnchor constraintEqualToAnchor:vc.view.trailingAnchor constant:-8.0],
        [sb.heightAnchor constraintEqualToConstant:44.0],

        [tv.topAnchor constraintEqualToAnchor:sb.bottomAnchor constant:2.0],
        [tv.leadingAnchor constraintEqualToAnchor:vc.view.leadingAnchor],
        [tv.trailingAnchor constraintEqualToAnchor:vc.view.trailingAnchor],
        [tv.bottomAnchor constraintEqualToAnchor:vc.view.bottomAnchor],

        [spin.centerXAnchor constraintEqualToAnchor:tv.centerXAnchor],
        [spin.centerYAnchor constraintEqualToAnchor:tv.centerYAnchor],
        [emptyLbl.centerXAnchor constraintEqualToAnchor:tv.centerXAnchor],
        [emptyLbl.centerYAnchor constraintEqualToAnchor:tv.centerYAnchor],
        nil]];

    objc_setAssociatedObject(vc, &kAppSearchBarKey, sb, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(vc, &kAppTableViewKey, tv, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(vc, &kAppSpinnerKey, spin, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(vc, &kAppEmptyLabelKey, emptyLbl, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

    sn_app_refresh_prefs_cache(vc);
    sn_app_start_load(vc);
}

static void sn_app_view_will_appear(id self, SEL _cmd, BOOL animated) {
    struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
    ((void (*)(struct objc_super *, SEL, BOOL))objc_msgSendSuper)(&sup, _cmd, animated);
    sn_app_refresh_prefs_cache(self);
    UITableView *tv = objc_getAssociatedObject(self, &kAppTableViewKey);
    if ([tv isKindOfClass:[UITableView class]]) [tv reloadData];
}

static void sn_app_view_will_disappear(id self, SEL _cmd, BOOL animated) {
    struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
    ((void (*)(struct objc_super *, SEL, BOOL))objc_msgSendSuper)(&sup, _cmd, animated);
    [[NSNotificationCenter defaultCenter] postNotificationName:NSSTR("VesperaAppsDidChange") object:nil];
}

static NSInteger sn_app_num_rows(id self, SEL _cmd, UITableView *tv, NSInteger sec) {
    (void)_cmd;
    (void)tv;
    (void)sec;
    NSArray *items = objc_getAssociatedObject(self, &kAppFilteredListKey);
    return items ? (NSInteger)items.count : 0;
}

static UITableViewCell *sn_app_cell(id self, SEL _cmd, UITableView *tv, NSIndexPath *ip) {
    (void)_cmd;
    NSString *cid = NSSTR("VSPAppCell");
    UITableViewCell *cell = [tv dequeueReusableCellWithIdentifier:cid];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:cid];
    }
    NSArray *items = objc_getAssociatedObject(self, &kAppFilteredListKey);
    if (!items || ip.row < 0 || (NSUInteger)ip.row >= items.count) return cell;

    NSMutableSet *sel = objc_getAssociatedObject(self, &kAppSelectedKey);
    NSDictionary *overrides = objc_getAssociatedObject(self, &kAppOverridesKey);
    NSDictionary *row = [items objectAtIndex:(NSUInteger)ip.row];
    NSString *bid = [row objectForKey:NSSTR("bid")];
    NSString *name = [row objectForKey:NSSTR("name")];
    NSDictionary *ov = [overrides isKindOfClass:[NSDictionary class]] ? [overrides objectForKey:bid] : nil;
    BOOL custom = ([ov isKindOfClass:[NSDictionary class]] && [[ov objectForKey:NSSTR("customEnabled")] boolValue]);

    cell.textLabel.text = name;
    cell.detailTextLabel.text = custom ? [NSString stringWithFormat:NSSTR("%@ · Custom"), bid] : bid;
    cell.detailTextLabel.textColor = [UIColor secondaryLabelColor];

    UISwitch *sw = [[UISwitch alloc] init];
    sw.on = [sel containsObject:bid];
    objc_setAssociatedObject(sw, &kSwitchBidKey, bid, OBJC_ASSOCIATION_COPY_NONATOMIC);
    [sw addTarget:self action:@selector(onAppSwitchChanged:) forControlEvents:UIControlEventValueChanged];
    cell.accessoryView = sw;

    SEL icSel = sel_registerName("_applicationIconImageForBundleIdentifier:format:scale:");
    if ([UIImage respondsToSelector:icSel]) {
        cell.imageView.image = [UIImage _applicationIconImageForBundleIdentifier:bid
                                                                          format:0
                                                                           scale:[UIScreen mainScreen].scale];
    }
    return cell;
}

static void sn_app_did_select(id self, SEL _cmd, UITableView *tv, NSIndexPath *ip) {
    (void)_cmd;
    [tv deselectRowAtIndexPath:ip animated:YES];
    NSArray *items = objc_getAssociatedObject(self, &kAppFilteredListKey);
    if (!items || ip.row < 0 || (NSUInteger)ip.row >= items.count) return;
    NSDictionary *row = [items objectAtIndex:(NSUInteger)ip.row];
    Class detCls = objc_lookUpClass("VesperaAppDetailController");
    if (!detCls) return;
    UIViewController *det = [[detCls alloc] init];
    objc_setAssociatedObject(det, &kDetailBidKey, [row objectForKey:NSSTR("bid")], OBJC_ASSOCIATION_COPY_NONATOMIC);
    objc_setAssociatedObject(det, &kDetailNameKey, [row objectForKey:NSSTR("name")], OBJC_ASSOCIATION_COPY_NONATOMIC);
    [((UIViewController *)self).navigationController pushViewController:det animated:YES];
}

/* ---- Root PSListController ---- */

static id make_switch_spec(id target, NSString *label, NSString *key, id defVal) {
    Class psSpec = objc_getClass("PSSpecifier");
    SEL prefSel = sel_registerName("preferenceSpecifierNamed:target:set:get:detail:cell:edit:");
    id sp = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, prefSel, label, target,
        sel_registerName("setPrefValue:specifier:"),
        sel_registerName("readPrefValue:"),
        Nil, 6 /* PSSwitchCell */, Nil);
    SEL setProp = sel_registerName("setProperty:forKey:");
    ((void (*)(id, SEL, id, id))objc_msgSend)(sp, setProp, key, NSSTR("key"));
    ((void (*)(id, SEL, id, id))objc_msgSend)(sp, setProp, defVal, NSSTR("default"));
    return sp;
}

static id make_group_spec(NSString *title, NSString *footer) {
    Class psSpec = objc_getClass("PSSpecifier");
    SEL grpSel = sel_registerName("groupSpecifierWithName:");
    id g = ((id (*)(id, SEL, id))objc_msgSend)(psSpec, grpSel, title);
    if (footer) {
        SEL setProp = sel_registerName("setProperty:forKey:");
        ((void (*)(id, SEL, id, id))objc_msgSend)(g, setProp, footer, NSSTR("footerText"));
    }
    return g;
}

static void root_present_route(id self, NSString *route) {
    if (!route || route.length == 0) return;
    UIViewController *vc = (UIViewController *)self;
    if (vc.presentedViewController) return;
    Class dstCls = objc_lookUpClass(route.UTF8String);
    if (!dstCls) return;
    UIViewController *dst = [[dstCls alloc] init];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:dst];
    nav.modalPresentationStyle = UIModalPresentationPageSheet;
    if ([nav respondsToSelector:@selector(sheetPresentationController)]) {
        UISheetPresentationController *sheet = nav.sheetPresentationController;
        if (sheet) {
            sheet.detents = [NSArray arrayWithObjects:
                [UISheetPresentationControllerDetent largeDetent],
                nil];
            sheet.prefersGrabberVisible = YES;
        }
    }
    [vc presentViewController:nav animated:YES completion:nil];
}

static void root_open_target_apps(id self, SEL _cmd, id spec) {
    (void)_cmd;
    (void)spec;
    root_present_route(self, NSSTR("VesperaAppListController"));
}

static void root_reset_all_data(id self, SEL _cmd, id spec) {
    (void)_cmd;
    (void)spec;
    NSMutableDictionary *p = sn_load_prefs();
    [p setObject:[NSNumber numberWithDouble:[[NSDate date] timeIntervalSince1970]] forKey:NSSTR("resetAllTs")];
    sn_save_prefs(p);
    sn_show_alert((UIViewController *)self,
                  NSSTR("Reset Scheduled"),
                  NSSTR("All saved purchases, receipts, and crash guards will be cleared on each app's next launch."));
}

static id root_specifiers(id self, SEL _cmd) {
    (void)_cmd;
    id cached = objc_getAssociatedObject(self, &kRootSpecsKey);
    if (cached) return cached;

    Class psSpec = objc_getClass("PSSpecifier");
    NSMutableArray *arr = [NSMutableArray array];

    [arr addObject:make_group_spec(NSSTR("Vespera Engine"),
                                   NSSTR("Clean rootless StoreKit 1 + StoreKit 2 + local PKCS#7 receipt & SDK bypass."))];
    [arr addObject:make_switch_spec(self, NSSTR("Enable Vespera"), NSSTR("enabled"), NSBOOL(YES))];
    [arr addObject:make_switch_spec(self, NSSTR("StoreKit 1 Bypass"), NSSTR("sk1Enabled"), NSBOOL(YES))];
    [arr addObject:make_switch_spec(self, NSSTR("StoreKit 2 Bypass (Beta)"), NSSTR("sk2Enabled"), NSBOOL(YES))];
    [arr addObject:make_switch_spec(self, NSSTR("Local PKCS#7 + verifyReceipt"), NSSTR("receiptsEnabled"), NSBOOL(YES))];
    [arr addObject:make_switch_spec(self, NSSTR("0.00 Price Display"), NSSTR("zeroPrice"), NSBOOL(NO))];
    [arr addObject:make_switch_spec(self, NSSTR("Sideloaded Products Fix"), NSSTR("sideloadFix"), NSBOOL(NO))];
    [arr addObject:make_switch_spec(self, NSSTR("Stealth Mode"), NSSTR("stealthMode"), NSBOOL(YES))];
    [arr addObject:make_switch_spec(self, NSSTR("Debug Logging"), NSSTR("debugLog"), NSBOOL(NO))];

    [arr addObject:make_group_spec(NSSTR("Injection Scope"),
                                   NSSTR("Toggle apps directly or tap a row to configure per-app overrides."))];
    [arr addObject:make_switch_spec(self, NSSTR("Global Mode (All StoreKit Apps)"), NSSTR("globalMode"), NSBOOL(NO))];

    SEL prefSel = sel_registerName("preferenceSpecifierNamed:target:set:get:detail:cell:edit:");
    SEL setProp = sel_registerName("setProperty:forKey:");
    id appLink = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, prefSel, NSSTR("Target Applications"), self,
        NULL, sel_registerName("readAppsSummary:"),
        Nil, 2 /* PSLinkListCell */, Nil);
    ((void (*)(id, SEL, id, id))objc_msgSend)(appLink, setProp, NSSTR("VesperaAppListController"), NSSTR("vesperaRoute"));
    ((void (*)(id, SEL, id, id))objc_msgSend)(appLink, setProp, NSBOOL(YES), NSSTR("enabled"));
    ((void (*)(id, SEL, id, id))objc_msgSend)(appLink, setProp, NSSTR("vespera_target_apps"), NSSTR("id"));
    ((void (*)(id, SEL, SEL))objc_msgSend)(appLink, sel_registerName("setControllerLoadAction:"), sel_registerName("openTargetApps:"));
    [arr addObject:appLink];

    [arr addObject:make_group_spec(NSSTR("Maintenance"),
                                   NSSTR("Clears persisted purchases, local receipts, and crash-loop guards on next launch."))];
    id resetBtn = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, prefSel, NSSTR("Reset All Saved Purchases & Guards"), self,
        NULL, NULL, Nil, 13 /* PSButtonCell */, Nil);
    ((void (*)(id, SEL, id, id))objc_msgSend)(resetBtn, setProp, NSBOOL(YES), NSSTR("enabled"));
    ((void (*)(id, SEL, SEL))objc_msgSend)(resetBtn, sel_registerName("setButtonAction:"), sel_registerName("resetAllData:"));
    [arr addObject:resetBtn];

    objc_setAssociatedObject(self, &kRootSpecsKey, arr, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    if ([self respondsToSelector:@selector(setSpecifiers:)]) {
        ((void (*)(id, SEL, id))objc_msgSend)(self, @selector(setSpecifiers:), arr);
    }
    return arr;
}

static id root_read_pref(id self, SEL _cmd, id spec) {
    (void)self;
    (void)_cmd;
    NSString *key = ((id (*)(id, SEL, id))objc_msgSend)(spec, sel_registerName("propertyForKey:"), NSSTR("key"));
    id defVal = ((id (*)(id, SEL, id))objc_msgSend)(spec, sel_registerName("propertyForKey:"), NSSTR("default"));
    NSDictionary *p = sn_load_prefs();
    id val = [p objectForKey:key];
    return val ? val : (defVal ? defVal : NSBOOL(NO));
}

static void root_set_pref(id self, SEL _cmd, id val, id spec) {
    (void)self;
    (void)_cmd;
    NSString *key = ((id (*)(id, SEL, id))objc_msgSend)(spec, sel_registerName("propertyForKey:"), NSSTR("key"));
    if (!key) return;
    NSMutableDictionary *p = sn_load_prefs();
    [p setObject:(val ? val : NSBOOL(NO)) forKey:key];
    sn_save_prefs(p);
}

static id root_read_apps_summary(id self, SEL _cmd, id spec) {
    (void)self;
    (void)_cmd;
    (void)spec;
    NSDictionary *p = sn_load_prefs();
    NSArray *apps = [p objectForKey:NSSTR("apps")];
    NSUInteger c = [apps isKindOfClass:[NSArray class]] ? apps.count : 0;
    return [NSString stringWithFormat:NSSTR("%lu selected"), (unsigned long)c];
}

static void root_refresh_summary(id self) {
    NSArray *specs = objc_getAssociatedObject(self, &kRootSpecsKey);
    if (specs && [self respondsToSelector:@selector(reloadSpecifier:animated:)]) {
        for (id sp in specs) {
            if ([sp respondsToSelector:@selector(propertyForKey:)] &&
                ((id (*)(id, SEL, id))objc_msgSend)(sp, @selector(propertyForKey:), NSSTR("vesperaRoute"))) {
                ((void (*)(id, SEL, id, BOOL))objc_msgSend)(self, @selector(reloadSpecifier:animated:), sp, NO);
            }
        }
    }
}

static void root_on_apps_changed(id self, SEL _cmd, id note) {
    (void)_cmd;
    (void)note;
    root_refresh_summary(self);
}

static void root_view_did_load(id self, SEL _cmd) {
    Class psListCls = objc_lookUpClass("PSListController");
    struct objc_super sup = { self, psListCls };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, _cmd);
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onVesperaAppsChanged:)
                                                 name:NSSTR("VesperaAppsDidChange")
                                               object:nil];
}

static void root_view_will_appear(id self, SEL _cmd, BOOL animated) {
    Class psListCls = objc_lookUpClass("PSListController");
    struct objc_super sup = { self, psListCls };
    ((void (*)(struct objc_super *, SEL, BOOL))objc_msgSendSuper)(&sup, _cmd, animated);
    root_refresh_summary(self);
}

static void root_did_select_row(id self, SEL _cmd, UITableView *tv, NSIndexPath *ip) {
    if ([self respondsToSelector:@selector(specifierAtIndexPath:)]) {
        id spec = ((id (*)(id, SEL, id))objc_msgSend)(self, @selector(specifierAtIndexPath:), ip);
        NSString *route = (spec && [spec respondsToSelector:@selector(propertyForKey:)])
            ? ((id (*)(id, SEL, id))objc_msgSend)(spec, @selector(propertyForKey:), NSSTR("vesperaRoute"))
            : nil;
        if (route.length > 0) {
            [tv deselectRowAtIndexPath:ip animated:YES];
            root_present_route(self, route);
            return;
        }
    }
    Class psListCls = objc_lookUpClass("PSListController");
    struct objc_super sup = { self, psListCls };
    ((void (*)(struct objc_super *, SEL, id, id))objc_msgSendSuper)(&sup, _cmd, tv, ip);
}

__attribute__((constructor))
static void sn_prefs_register_classes(void) {
    Class uiVC = [UIViewController class];
    Class psList = objc_lookUpClass("PSListController");

    if (uiVC && !objc_lookUpClass("VesperaAppDetailController")) {
        Class dcls = objc_allocateClassPair(uiVC, "VesperaAppDetailController", 0);
        if (dcls) {
            class_addMethod(dcls, @selector(viewDidLoad), (IMP)detail_view_did_load, "v@:");
            class_addMethod(dcls, @selector(numberOfSectionsInTableView:), (IMP)detail_num_sections, "q@:@");
            class_addMethod(dcls, @selector(tableView:numberOfRowsInSection:), (IMP)detail_num_rows, "q@:@q");
            class_addMethod(dcls, @selector(tableView:titleForHeaderInSection:), (IMP)detail_section_title, "@@:@q");
            class_addMethod(dcls, @selector(tableView:cellForRowAtIndexPath:), (IMP)detail_cell, "@@:@@");
            class_addMethod(dcls, @selector(tableView:didSelectRowAtIndexPath:), (IMP)detail_did_select, "v@:@@");
            class_addMethod(dcls, sel_registerName("onDetailSwitchChanged:"), (IMP)detail_switch_changed, "v@:@");
            objc_registerClassPair(dcls);
        }
    }

    if (uiVC && !objc_lookUpClass("VesperaAppListController")) {
        Class cls = objc_allocateClassPair(uiVC, "VesperaAppListController", 0);
        if (cls) {
            class_addMethod(cls, @selector(viewDidLoad), (IMP)sn_app_view_did_load, "v@:");
            class_addMethod(cls, @selector(viewWillAppear:), (IMP)sn_app_view_will_appear, "v@:B");
            class_addMethod(cls, @selector(viewWillDisappear:), (IMP)sn_app_view_will_disappear, "v@:B");
            class_addMethod(cls, @selector(dismissPicker), (IMP)sn_app_dismiss, "v@:");
            class_addMethod(cls, @selector(searchBar:textDidChange:), (IMP)sn_app_search_changed, "v@:@@");
            class_addMethod(cls, @selector(searchBarSearchButtonClicked:), (IMP)sn_app_search_clicked, "v@:@");
            class_addMethod(cls, sel_registerName("onAppSwitchChanged:"), (IMP)sn_app_switch_changed, "v@:@");
            class_addMethod(cls, @selector(tableView:numberOfRowsInSection:), (IMP)sn_app_num_rows, "q@:@q");
            class_addMethod(cls, @selector(tableView:cellForRowAtIndexPath:), (IMP)sn_app_cell, "@@:@@");
            class_addMethod(cls, @selector(tableView:didSelectRowAtIndexPath:), (IMP)sn_app_did_select, "v@:@@");
            objc_registerClassPair(cls);
        }
    }

    if (psList && !objc_lookUpClass("VesperaRootListController")) {
        Class rcls = objc_allocateClassPair(psList, "VesperaRootListController", 0);
        if (rcls) {
            class_addMethod(rcls, sel_registerName("specifiers"), (IMP)root_specifiers, "@@:");
            class_addMethod(rcls, @selector(viewDidLoad), (IMP)root_view_did_load, "v@:");
            class_addMethod(rcls, @selector(viewWillAppear:), (IMP)root_view_will_appear, "v@:B");
            class_addMethod(rcls, @selector(onVesperaAppsChanged:), (IMP)root_on_apps_changed, "v@:@");
            class_addMethod(rcls, @selector(tableView:didSelectRowAtIndexPath:), (IMP)root_did_select_row, "v@:@@");
            class_addMethod(rcls, sel_registerName("readPrefValue:"), (IMP)root_read_pref, "@@:@");
            class_addMethod(rcls, sel_registerName("setPrefValue:specifier:"), (IMP)root_set_pref, "v@:@@");
            class_addMethod(rcls, sel_registerName("readAppsSummary:"), (IMP)root_read_apps_summary, "@@:@");
            class_addMethod(rcls, sel_registerName("openTargetApps:"), (IMP)root_open_target_apps, "v@:@");
            class_addMethod(rcls, sel_registerName("resetAllData:"), (IMP)root_reset_all_data, "v@:@");
            objc_registerClassPair(rcls);
        }
    }
}
