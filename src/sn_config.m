#import "sn_config.h"
#import "sn_rebind.h"

#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <os/lock.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static sn_prefs_t g_prefs = {
    .enabled = true,
    .global_mode = false,
    .sk1_enabled = true,
    .sk2_enabled = true,
    .receipts_enabled = true,
    .zero_price = false,
    .sideload_fix = false,
    .stealth_mode = true,
    .debug_log = false,
};

static NSArray<NSString *> *g_enabled_apps = nil;
static os_unfair_lock g_log_lock = OS_UNFAIR_LOCK_INIT;
static char g_log_path[512] = {0};

#define SN_MAX_SWIZZLES 96
typedef struct {
    uintptr_t hook_stripped;
    const void *orig_imp;
} sn_swizzle_rec_t;

static sn_swizzle_rec_t g_swizzles[SN_MAX_SWIZZLES];
static size_t g_swizzle_cnt = 0;
static os_unfair_lock g_swizzle_lock = OS_UNFAIR_LOCK_INIT;

static uintptr_t strip_ptr_u64(uint64_t p) {
    return (uintptr_t)(p & 0x0000007fffffffffULL);
}

static bool read_bool(NSDictionary *d, NSString *key, bool def) {
    id v = d[key];
    if (!v || ![v respondsToSelector:@selector(boolValue)]) return def;
    return [v boolValue];
}

static id read_cfpref_val(CFStringRef key) {
    CFPropertyListRef pl = CFPreferencesCopyAppValue(key, CFSTR(SN_PREFS_ID));
    return pl ? (__bridge_transfer id)pl : nil;
}

void sn_config_reload(void) {
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:@SN_PREFS_PATH];
    if (!d) {
        d = [NSDictionary dictionaryWithContentsOfFile:@SN_PREFS_FALLBACK_PATH];
    }
    if (!d) {
        CFPreferencesAppSynchronize(CFSTR(SN_PREFS_ID));
        NSMutableDictionary *m = [NSMutableDictionary dictionary];
        CFStringRef keys[] = {
            CFSTR("enabled"), CFSTR("globalMode"), CFSTR("sk1Enabled"),
            CFSTR("sk2Enabled"), CFSTR("receiptsEnabled"), CFSTR("zeroPrice"),
            CFSTR("sideloadFix"), CFSTR("stealthMode"), CFSTR("debugLog"), CFSTR("apps")
        };
        for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
            id v = read_cfpref_val(keys[i]);
            if (v) m[(__bridge NSString *)keys[i]] = v;
        }
        d = m;
    }
    if (!d) d = @{};

    g_prefs.enabled = read_bool(d, @"enabled", true);
    g_prefs.global_mode = read_bool(d, @"globalMode", false);
    g_prefs.sk1_enabled = read_bool(d, @"sk1Enabled", true);
    g_prefs.sk2_enabled = read_bool(d, @"sk2Enabled", true);
    g_prefs.receipts_enabled = read_bool(d, @"receiptsEnabled", true);
    g_prefs.zero_price = read_bool(d, @"zeroPrice", false);
    g_prefs.sideload_fix = read_bool(d, @"sideloadFix", false);
    g_prefs.stealth_mode = read_bool(d, @"stealthMode", true);
    g_prefs.debug_log = read_bool(d, @"debugLog", false);

    if (access("/tmp/vespera_debug.enable", F_OK) == 0) {
        g_prefs.debug_log = true;
    }

    id apps = d[@"apps"];
    if ([apps isKindOfClass:[NSArray class]]) {
        g_enabled_apps = [apps copy];
    } else {
        g_enabled_apps = @[];
    }
}

const sn_prefs_t *sn_config_get(void) {
    return &g_prefs;
}

bool sn_config_should_activate_for_current_process(void) {
    NSProcessInfo *pi = [NSProcessInfo processInfo];
    if (!pi) return false;
    NSArray<NSString *> *args = [pi arguments];
    if (args.count == 0) return false;
    NSString *exe = args[0];
    if (![exe containsString:@"/Bundle/Application/"] || [exe containsString:@".appex/"]) {
        return false;
    }

    NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
    if (!bid || bid.length == 0) return false;
    if ([bid hasPrefix:@"com.apple."]) return false;

    sn_config_reload();

    if (access("/tmp/vespera_force_all", F_OK) == 0) return true;
    if (!g_prefs.enabled) return false;
    if (g_prefs.global_mode) return true;

    NSString *forceBid = [NSString stringWithContentsOfFile:@"/tmp/vespera_force_bundle"
                                                   encoding:NSUTF8StringEncoding
                                                      error:nil];
    if (forceBid) {
        forceBid = [forceBid stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if ([forceBid isEqualToString:bid]) return true;
    }

    for (id item in g_enabled_apps) {
        if ([item isKindOfClass:[NSString class]] && [(NSString *)item isEqualToString:bid]) {
            return true;
        }
    }
    return false;
}

void sn_logf(const char *tag, const char *fmt, ...) {
    if (!g_prefs.debug_log || !fmt) return;

    char msg[768];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    os_unfair_lock_lock(&g_log_lock);
    if (g_log_path[0] == '\0') {
        NSArray<NSString *> *caches = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES);
        NSString *dir = caches.firstObject ?: @"/tmp";
        NSString *p = [dir stringByAppendingPathComponent:@"vespera.log"];
        strlcpy(g_log_path, [p UTF8String], sizeof(g_log_path));
    }
    FILE *fp = fopen(g_log_path, "a");
    if (fp) {
        fprintf(fp, "[Vespera][%s] %s\n", tag ? tag : "LOG", msg);
        fclose(fp);
    }
    os_unfair_lock_unlock(&g_log_lock);
}

static void record_swizzle(IMP repl, IMP orig) {
    if (!repl || !orig) return;
    uintptr_t s = strip_ptr_u64((uint64_t)(uintptr_t)repl);
    os_unfair_lock_lock(&g_swizzle_lock);
    if (g_swizzle_cnt < SN_MAX_SWIZZLES) {
        g_swizzles[g_swizzle_cnt].hook_stripped = s;
        g_swizzles[g_swizzle_cnt].orig_imp = (const void *)orig;
        g_swizzle_cnt++;
    }
    os_unfair_lock_unlock(&g_swizzle_lock);
}

const void *sn_lookup_orig_imp(const void *hook_addr) {
    if (!hook_addr) return NULL;
    uintptr_t s = strip_ptr_u64((uint64_t)(uintptr_t)hook_addr);
    os_unfair_lock_lock(&g_swizzle_lock);
    for (size_t i = 0; i < g_swizzle_cnt; i++) {
        if (g_swizzles[i].hook_stripped == s) {
            const void *orig = g_swizzles[i].orig_imp;
            os_unfair_lock_unlock(&g_swizzle_lock);
            return orig;
        }
    }
    os_unfair_lock_unlock(&g_swizzle_lock);
    return NULL;
}

static bool swizzle_impl(Class cls, SEL sel, IMP repl, IMP *out_orig, bool is_class) {
    if (!cls || !sel || !repl) return false;
    Method m = is_class ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
    if (!m) return false;
    Class target = is_class ? object_getClass((id)cls) : cls;
    const char *enc = method_getTypeEncoding(m);
    IMP orig = method_getImplementation(m);
    if (class_addMethod(target, sel, repl, enc)) {
        if (out_orig) *out_orig = orig;
        record_swizzle(repl, orig);
        return true;
    }
    orig = method_setImplementation(m, repl);
    if (out_orig) *out_orig = orig;
    record_swizzle(repl, orig);
    return true;
}

bool sn_swizzle_instance(Class cls, SEL sel, IMP repl, IMP *out_orig) {
    return swizzle_impl(cls, sel, repl, out_orig, false);
}

bool sn_swizzle_class(Class cls, SEL sel, IMP repl, IMP *out_orig) {
    return swizzle_impl(cls, sel, repl, out_orig, true);
}

static uintptr_t g_self_start = 0;

uintptr_t sn_self_image_base(void) {
    if (!g_self_start) {
        Dl_info di;
        memset(&di, 0, sizeof(di));
        if (dladdr((const void *)&sn_config_get, &di) && di.dli_fbase) {
            g_self_start = (uintptr_t)di.dli_fbase;
        }
    }
    return g_self_start;
}

static bool is_caller_self(uintptr_t lr) {
    uintptr_t s = strip_ptr_u64((uint64_t)lr);
    uintptr_t base = sn_self_image_base();
    if (base && s >= base && s < base + 0x200000ULL) {
        return true;
    }
    return false;
}

static const char *(*orig_dyld_get_image_name)(uint32_t) = NULL;
static int (*orig_dladdr)(const void *, Dl_info *) = NULL;
static Class (*orig_objc_getClass)(const char *) = NULL;
static IMP (*orig_class_getMethodImplementation)(Class, SEL) = NULL;
static IMP (*orig_method_getImplementation)(Method) = NULL;

static const char *hook_dyld_get_image_name(uint32_t image_index) {
    const char *nm = orig_dyld_get_image_name ? orig_dyld_get_image_name(image_index) : NULL;
    if (nm && (strcasestr(nm, "Vespera") || strcasestr(nm, "libellekit"))) {
        return "/usr/lib/libSystem.B.dylib";
    }
    return nm;
}

static int hook_dladdr(const void *addr, Dl_info *info) {
    if (addr) {
        const void *orig_imp = sn_lookup_orig_imp(addr);
        if (orig_imp && orig_dladdr) {
            return orig_dladdr(orig_imp, info);
        }
    }
    int r = orig_dladdr ? orig_dladdr(addr, info) : 0;
    if (r != 0 && info && info->dli_fname && strcasestr(info->dli_fname, "Vespera")) {
        memset(info, 0, sizeof(*info));
        return 0;
    }
    return r;
}

static Class hook_objc_getClass(const char *name) {
    if (name && (strncmp(name, "VSPLocalURLTask", 15) == 0 ||
                 strncmp(name, "VSPURLProtocol", 14) == 0)) {
        return Nil;
    }
    return orig_objc_getClass ? orig_objc_getClass(name) : Nil;
}

static IMP hook_class_getMethodImplementation(Class cls, SEL name) {
    IMP imp = orig_class_getMethodImplementation ? orig_class_getMethodImplementation(cls, name) : NULL;
    if (imp && !is_caller_self((uintptr_t)__builtin_return_address(0))) {
        const void *orig = sn_lookup_orig_imp((const void *)imp);
        if (orig) return (IMP)orig;
    }
    return imp;
}

static IMP hook_method_getImplementation(Method m) {
    IMP imp = orig_method_getImplementation ? orig_method_getImplementation(m) : NULL;
    if (imp && !is_caller_self((uintptr_t)__builtin_return_address(0))) {
        const void *orig = sn_lookup_orig_imp((const void *)imp);
        if (orig) return (IMP)orig;
    }
    return imp;
}

void sn_install_stealth_hooks(void) {
    static bool installed = false;
    if (installed) return;
    installed = true;
    uintptr_t self_base = sn_self_image_base();

    /* If another stealth runtime already rebinds dyld/objc GOT slots, avoid stacking redundant hooks. */
    if (dlsym(RTLD_DEFAULT, "core_next_dladdr_post") != NULL) {
        sn_logf("STEALTH", "External stealth runtime present; skipping redundant GOT stealth hooks");
        return;
    }

    orig_dyld_get_image_name = (const char *(*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_name");
    orig_dladdr = (int (*)(const void *, Dl_info *))dlsym(RTLD_DEFAULT, "dladdr");
    orig_objc_getClass = (Class (*)(const char *))dlsym(RTLD_DEFAULT, "objc_getClass");
    orig_class_getMethodImplementation = (IMP (*)(Class, SEL))dlsym(RTLD_DEFAULT, "class_getMethodImplementation");
    orig_method_getImplementation = (IMP (*)(Method))dlsym(RTLD_DEFAULT, "method_getImplementation");

    sn_rebind_pair_t pairs[] = {
        { "_dyld_get_image_name", (void *)orig_dyld_get_image_name, (void *)hook_dyld_get_image_name },
        { "dladdr", (void *)orig_dladdr, (void *)hook_dladdr },
        { "objc_getClass", (void *)orig_objc_getClass, (void *)hook_objc_getClass },
        { "class_getMethodImplementation", (void *)orig_class_getMethodImplementation, (void *)hook_class_getMethodImplementation },
        { "method_getImplementation", (void *)orig_method_getImplementation, (void *)hook_method_getImplementation },
    };
    sn_rebind_app_images(pairs, sizeof(pairs) / sizeof(pairs[0]), self_base);
}
