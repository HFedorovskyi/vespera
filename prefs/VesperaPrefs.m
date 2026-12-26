#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <unistd.h>

#define NSSTR(s) [NSString stringWithUTF8String:(s)]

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
    if (!m[NSSTR("enabled")]) m[NSSTR("enabled")] = @YES;
    if (!m[NSSTR("sk1Enabled")]) m[NSSTR("sk1Enabled")] = @YES;
    if (!m[NSSTR("sk2Enabled")]) m[NSSTR("sk2Enabled")] = @YES;
    if (!m[NSSTR("receiptsEnabled")]) m[NSSTR("receiptsEnabled")] = @YES;
    if (!m[NSSTR("stealthMode")]) m[NSSTR("stealthMode")] = @YES;
    if (![m[NSSTR("apps")] isKindOfClass:[NSArray class]]) m[NSSTR("apps")] = @[];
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
    return [da[NSSTR("name")] localizedCaseInsensitiveCompare:db[NSSTR("name")]];
}

static const char kRootSpecsKey;
static const char kAppListKey;
static const char kAppSelectedKey;

/* ---- Installed User Apps Picker ---- */

static void sn_app_load_list(UIViewController *self) {
    NSMutableArray *items = [NSMutableArray array];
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
                [items addObject:@{
                    NSSTR("bid"): bid,
                    NSSTR("name"): (name && name.length > 0) ? name : bid,
                }];
            }
        }
    }
    [items sortUsingFunction:sn_app_compare context:NULL];

    NSMutableDictionary *p = sn_load_prefs();
    NSMutableSet *sel = [NSMutableSet setWithArray:p[NSSTR("apps")] ?: @[]];
    objc_setAssociatedObject(self, &kAppListKey, items, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(self, &kAppSelectedKey, sel, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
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
    vc.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                             target:vc
                             action:@selector(dismissPicker)];
    sn_app_load_list(vc);

    UITableView *tv = [[UITableView alloc] initWithFrame:vc.view.bounds style:UITableViewStyleInsetGrouped];
    tv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    tv.dataSource = (id<UITableViewDataSource>)vc;
    tv.delegate = (id<UITableViewDelegate>)vc;
    tv.tag = 9001;
    [vc.view addSubview:tv];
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
    NSArray *items = objc_getAssociatedObject(self, &kAppListKey);
    return (NSInteger)items.count;
}

static UITableViewCell *sn_app_cell(id self, SEL _cmd, UITableView *tv, NSIndexPath *ip) {
    (void)_cmd;
    NSString *cid = NSSTR("VSPAppCell");
    UITableViewCell *cell = [tv dequeueReusableCellWithIdentifier:cid];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:cid];
    }
    NSArray *items = objc_getAssociatedObject(self, &kAppListKey);
    NSMutableSet *sel = objc_getAssociatedObject(self, &kAppSelectedKey);
    NSDictionary *row = items[(NSUInteger)ip.row];
    NSString *bid = row[NSSTR("bid")];
    cell.textLabel.text = row[NSSTR("name")];
    cell.detailTextLabel.text = bid;
    cell.detailTextLabel.textColor = [UIColor secondaryLabelColor];
    cell.accessoryType = [sel containsObject:bid] ? UITableViewCellAccessoryCheckmark : UITableViewCellAccessoryNone;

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
    NSArray *items = objc_getAssociatedObject(self, &kAppListKey);
    NSMutableSet *sel = objc_getAssociatedObject(self, &kAppSelectedKey);
    NSDictionary *row = items[(NSUInteger)ip.row];
    NSString *bid = row[NSSTR("bid")];
    if ([sel containsObject:bid]) {
        [sel removeObject:bid];
    } else {
        [sel addObject:bid];
    }
    NSMutableDictionary *p = sn_load_prefs();
    p[NSSTR("apps")] = [[sel allObjects] sortedArrayUsingSelector:@selector(compare:)];
    sn_save_prefs(p);
    [tv reloadRowsAtIndexPaths:@[ip] withRowAnimation:UITableViewRowAnimationNone];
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

static id root_specifiers(id self, SEL _cmd) {
    (void)_cmd;
    id cached = objc_getAssociatedObject(self, &kRootSpecsKey);
    if (cached) return cached;

    Class psSpec = objc_getClass("PSSpecifier");
    NSMutableArray *arr = [NSMutableArray array];

    [arr addObject:make_group_spec(NSSTR("Vespera Engine"),
                                   NSSTR("Clean rootless StoreKit 1 + StoreKit 2 + local PKCS#7 receipt bypass."))];
    [arr addObject:make_switch_spec(self, NSSTR("Enable Vespera"), NSSTR("enabled"), @YES)];
    [arr addObject:make_switch_spec(self, NSSTR("StoreKit 1 Bypass"), NSSTR("sk1Enabled"), @YES)];
    [arr addObject:make_switch_spec(self, NSSTR("StoreKit 2 Bypass (Beta)"), NSSTR("sk2Enabled"), @YES)];
    [arr addObject:make_switch_spec(self, NSSTR("Local PKCS#7 + verifyReceipt"), NSSTR("receiptsEnabled"), @YES)];
    [arr addObject:make_switch_spec(self, NSSTR("0.00 Price Display"), NSSTR("zeroPrice"), @NO)];
    [arr addObject:make_switch_spec(self, NSSTR("Sideloaded Products Fix"), NSSTR("sideloadFix"), @NO)];
    [arr addObject:make_switch_spec(self, NSSTR("Stealth Mode"), NSSTR("stealthMode"), @YES)];
    [arr addObject:make_switch_spec(self, NSSTR("Debug Logging"), NSSTR("debugLog"), @NO)];

    [arr addObject:make_group_spec(NSSTR("Injection Scope"),
                                   NSSTR("Select individual apps or enable Global Mode."))];
    [arr addObject:make_switch_spec(self, NSSTR("Global Mode (All StoreKit Apps)"), NSSTR("globalMode"), @NO)];

    SEL prefSel = sel_registerName("preferenceSpecifierNamed:target:set:get:detail:cell:edit:");
    id appLink = ((id (*)(id, SEL, id, id, SEL, SEL, Class, NSInteger, Class))objc_msgSend)(
        psSpec, prefSel, NSSTR("Target Applications"), self,
        NULL, sel_registerName("readAppsSummary:"),
        Nil, 2 /* PSLinkCell */, Nil);
    ((void (*)(id, SEL, id, id))objc_msgSend)(
        appLink, sel_registerName("setProperty:forKey:"),
        NSSTR("VesperaAppListController"), NSSTR("vesperaRoute"));
    [arr addObject:appLink];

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
    return p[key] ?: (defVal ?: @NO);
}

static void root_set_pref(id self, SEL _cmd, id val, id spec) {
    (void)self;
    (void)_cmd;
    NSString *key = ((id (*)(id, SEL, id))objc_msgSend)(spec, sel_registerName("propertyForKey:"), NSSTR("key"));
    if (!key) return;
    NSMutableDictionary *p = sn_load_prefs();
    p[key] = val ?: @NO;
    sn_save_prefs(p);
}

static id root_read_apps_summary(id self, SEL _cmd, id spec) {
    (void)self;
    (void)_cmd;
    (void)spec;
    NSDictionary *p = sn_load_prefs();
    NSArray *apps = p[NSSTR("apps")];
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
            Class dstCls = objc_lookUpClass(route.UTF8String);
            if (dstCls) {
                UIViewController *dst = [[dstCls alloc] init];
                UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:dst];
                [(UIViewController *)self presentViewController:nav animated:YES completion:nil];
            }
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

    if (uiVC && !objc_lookUpClass("VesperaAppListController")) {
        Class cls = objc_allocateClassPair(uiVC, "VesperaAppListController", 0);
        if (cls) {
            class_addMethod(cls, @selector(viewDidLoad), (IMP)sn_app_view_did_load, "v@:");
            class_addMethod(cls, @selector(viewWillDisappear:), (IMP)sn_app_view_will_disappear, "v@:B");
            class_addMethod(cls, @selector(dismissPicker), (IMP)sn_app_dismiss, "v@:");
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
            objc_registerClassPair(rcls);
        }
    }
}
