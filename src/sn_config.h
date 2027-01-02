#ifndef SN_CONFIG_H
#define SN_CONFIG_H

#import <Foundation/Foundation.h>
#include <objc/runtime.h>
#include <stdbool.h>
#include <stdint.h>

#define SN_PREFS_ID "me.fedorovskyi.vespera"
#define SN_PREFS_PATH "/var/jb/var/mobile/Library/Preferences/me.fedorovskyi.vespera.plist"
#define SN_PREFS_FALLBACK_PATH "/var/mobile/Library/Preferences/me.fedorovskyi.vespera.plist"

typedef struct {
    bool enabled;
    bool global_mode;
    bool sk1_enabled;
    bool sk2_enabled;
    bool receipts_enabled;
    bool zero_price;
    bool sideload_fix;
    bool stealth_mode;
    bool debug_log;
} sn_prefs_t;

const sn_prefs_t *sn_config_get(void);
bool sn_config_should_activate_for_current_process(void);
void sn_config_reload(void);

bool sn_config_begin_launch_guard(void);
void sn_config_mark_launch_stable(void);
void sn_config_apply_pending_resets(void);

void sn_logf(const char *tag, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

bool sn_swizzle_instance(Class cls, SEL sel, IMP repl, IMP *out_orig);
bool sn_swizzle_class(Class cls, SEL sel, IMP repl, IMP *out_orig);
const void *sn_lookup_orig_imp(const void *hook_addr);

uintptr_t sn_self_image_base(void);
void sn_install_stealth_hooks(void);

#endif /* SN_CONFIG_H */
