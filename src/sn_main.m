#import "sn_config.h"
#import "sn_receipt.h"
#import "sn_sk1.h"
#import "sn_sk2.h"

__attribute__((constructor))
static void vespera_ctor(void) {
    @autoreleasepool {
        if (!sn_config_should_activate_for_current_process()) {
            return;
        }
        if (!sn_config_begin_launch_guard()) {
            return;
        }
        const sn_prefs_t *cfg = sn_config_get();
        sn_logf("INIT", "Activating in %s (sk1=%d sk2=%d rcpt=%d stealth=%d)",
                [[[NSBundle mainBundle] bundleIdentifier] UTF8String],
                cfg->sk1_enabled ? 1 : 0,
                cfg->sk2_enabled ? 1 : 0,
                cfg->receipts_enabled ? 1 : 0,
                cfg->stealth_mode ? 1 : 0);

        if (cfg->stealth_mode) {
            sn_install_stealth_hooks();
        }
        if (cfg->receipts_enabled) {
            sn_receipt_install_hooks();
        }
        if (cfg->sk1_enabled) {
            sn_sk1_install_hooks();
        }
        if (cfg->sk2_enabled) {
            sn_sk2_install_hooks();
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            sn_config_mark_launch_stable();
        });
    }
}
