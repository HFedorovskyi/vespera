#import "sn_receipt.h"
#import "sn_asn1.h"
#import "sn_config.h"
#import "sn_rebind.h"

#import <CommonCrypto/CommonDigest.h>
#import <Security/Security.h>
#import <UIKit/UIKit.h>
#include <dlfcn.h>
#include <objc/runtime.h>
#include <os/lock.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

static os_unfair_lock g_rcpt_lock = OS_UNFAIR_LOCK_INIT;
static NSMutableOrderedSet<NSString *> *g_purchased_products = nil;
static NSMutableOrderedSet<NSString *> *g_active_purchases = nil;
static NSMutableDictionary<NSString *, NSNumber *> *g_product_subs = nil;
static NSMutableDictionary<NSString *, NSString *> *g_product_txids = nil;
static NSMutableDictionary<NSString *, NSString *> *g_adapty_access_levels = nil;
static NSMutableDictionary<NSString *, NSArray<NSString *> *> *g_rc_entitlements_by_product = nil;
static NSString *g_adapty_profile_id = nil;
static NSString *g_adapty_customer_user_id = nil;
static NSString *g_rc_app_user_id = nil;
static uint64_t g_adapty_last_ts_ms = 0;

static NSString *g_apphud_user_id = nil;
static NSString *g_apphud_internal_id = nil;
static NSMutableDictionary<NSString *, NSString *> *g_apphud_group_by_product = nil;
static NSArray *g_apphud_cached_paywalls = nil;
static NSArray *g_apphud_cached_placements = nil;
static NSDictionary *g_apphud_cached_currency = nil;

static NSString *g_qonv_uid = nil;
static NSMutableDictionary<NSString *, NSString *> *g_qonv_store_to_qid = nil;
static NSMutableDictionary<NSString *, NSArray<NSString *> *> *g_qonv_qid_to_entitlements = nil;
static NSArray *g_qonv_cached_products = nil;
static NSArray *g_qonv_cached_user_products = nil;
static NSArray *g_qonv_cached_offerings = nil;
static NSDictionary *g_qonv_cached_products_permissions = nil;

static SecKeyRef g_priv_key = NULL;
static SecKeyRef g_pub_key = NULL;
static NSData *g_cert_der = nil;
static NSData *g_xcode_cert_der = nil;
static NSData *g_spki_or_cert_sha256 = nil;
static NSData *g_xcode_cert_sha256 = nil;
static uint8_t g_opaque[16] = {
    0x4a, 0x19, 0x7c, 0x3b, 0x81, 0x05, 0xe4, 0x22,
    0x90, 0xfa, 0x62, 0x11, 0xd8, 0x5c, 0x39, 0x07
};
static uint64_t g_cert_serial = 0x5a3109f42ULL;

static bool ecdsa_sign_callback(void *ctx,
                                const uint8_t *msg,
                                size_t msg_len,
                                uint8_t *sig_out,
                                size_t *sig_len) {
    (void)ctx;
    if (!g_priv_key || !msg || !sig_out || !sig_len) return false;
    NSData *inData = [NSData dataWithBytesNoCopy:(void *)msg length:msg_len freeWhenDone:NO];
    CFErrorRef err = NULL;
    NSData *sig = (__bridge_transfer NSData *)SecKeyCreateSignature(
        g_priv_key,
        kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
        (__bridge CFDataRef)inData,
        &err);
    if (err) CFRelease(err);
    if (!sig || sig.length > *sig_len) return false;
    memcpy(sig_out, sig.bytes, sig.length);
    *sig_len = sig.length;
    return true;
}

static void ensure_crypto_identity_locked(void) {
    if (g_priv_key && g_cert_der) return;

    NSDictionary *attrs = @{
        (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
        (__bridge id)kSecAttrKeySizeInBits: @256,
    };
    CFErrorRef err = NULL;
    g_priv_key = SecKeyCreateRandomKey((__bridge CFDictionaryRef)attrs, &err);
    if (err) CFRelease(err);
    if (!g_priv_key) return;

    g_pub_key = SecKeyCopyPublicKey(g_priv_key);
    if (!g_pub_key) return;

    NSData *pubData = (__bridge_transfer NSData *)SecKeyCopyExternalRepresentation(g_pub_key, &err);
    if (err) CFRelease(err);
    if (!pubData || pubData.length != 65U) return;

    sn_buf_t cert;
    sn_buf_init(&cert, 512U);
    if (sn_build_ec_p256_x509(&cert, (const uint8_t *)pubData.bytes, pubData.length,
                              g_cert_serial, "Apple iTunes Store Receipt",
                              ecdsa_sign_callback, NULL)) {
        g_cert_der = [NSData dataWithBytes:cert.data length:cert.len];
        uint8_t digest[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(g_cert_der.bytes, (CC_LONG)g_cert_der.length, digest);
        g_spki_or_cert_sha256 = [NSData dataWithBytes:digest length:sizeof(digest)];
    }
    sn_buf_free(&cert);

    sn_buf_t xcert;
    sn_buf_init(&xcert, 512U);
    if (sn_build_ec_p256_x509(&xcert, (const uint8_t *)pubData.bytes, pubData.length,
                              g_cert_serial + 1ULL, "StoreKit Testing in Xcode",
                              ecdsa_sign_callback, NULL)) {
        g_xcode_cert_der = [NSData dataWithBytes:xcert.data length:xcert.len];
        uint8_t xdig[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(g_xcode_cert_der.bytes, (CC_LONG)g_xcode_cert_der.length, xdig);
        g_xcode_cert_sha256 = [NSData dataWithBytes:xdig length:sizeof(xdig)];
    }
    sn_buf_free(&xcert);
}

static NSString *rfc3339_from_date(NSDate *date) {
    NSDateFormatter *fmt = [[NSDateFormatter alloc] init];
    fmt.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    fmt.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
    fmt.dateFormat = @"yyyy-MM-dd'T'HH:mm:ss'Z'";
    return [fmt stringFromDate:date ?: [NSDate date]];
}

static NSString *apple_ms_date_from_date(NSDate *date, NSString **outMsStr, NSString **outGmtStr) {
    NSDate *d = date ?: [NSDate date];
    long long ms = (long long)([d timeIntervalSince1970] * 1000.0);
    if (outMsStr) *outMsStr = [NSString stringWithFormat:@"%lld", ms];
    NSDateFormatter *fmt = [[NSDateFormatter alloc] init];
    fmt.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    fmt.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
    fmt.dateFormat = @"yyyy-MM-dd HH:mm:ss 'Etc/GMT'";
    if (outGmtStr) *outGmtStr = [fmt stringFromDate:d];
    return *outMsStr ?: @"0";
}

static NSString *txid_for_product_locked(NSString *pid) {
    if (!g_product_txids) g_product_txids = [NSMutableDictionary dictionary];
    NSString *existing = g_product_txids[pid];
    if (existing) return existing;
    uint64_t rnd = 2000000000000000ULL + ((uint64_t)arc4random() << 16) + (uint64_t)arc4random();
    NSString *tx = [NSString stringWithFormat:@"%llu", (unsigned long long)rnd];
    g_product_txids[pid] = tx;
    return tx;
}

NSData *sn_receipt_cert_der(void) {
    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_crypto_identity_locked();
    NSData *res = [g_cert_der copy];
    os_unfair_lock_unlock(&g_rcpt_lock);
    return res;
}

NSData *sn_receipt_xcode_cert_der(void) {
    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_crypto_identity_locked();
    NSData *res = [g_xcode_cert_der copy];
    os_unfair_lock_unlock(&g_rcpt_lock);
    return res;
}

static bool g_persisted_loaded = false;

static NSURL *fallback_storekit_dir_url(void) {
    NSArray<NSString *> *dirs = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES);
    NSString *base = dirs.firstObject ?: NSTemporaryDirectory();
    NSString *dir = [base stringByAppendingPathComponent:@"StoreKit"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    return [NSURL fileURLWithPath:dir isDirectory:YES];
}

static NSURL *persisted_purchases_url(void) {
    return [fallback_storekit_dir_url() URLByAppendingPathComponent:@"vsp_purchases.plist"];
}

static void save_persisted_state_locked(void) {
    NSMutableDictionary *root = [NSMutableDictionary dictionary];
    root[@"active_purchases"] = g_active_purchases ? [g_active_purchases array] : @[];
    root[@"product_subs"] = g_product_subs ?: @{};
    root[@"product_txids"] = g_product_txids ?: @{};
    root[@"adapty_access_levels"] = g_adapty_access_levels ?: @{};
    root[@"rc_entitlements_by_product"] = g_rc_entitlements_by_product ?: @{};
    root[@"apphud_group_by_product"] = g_apphud_group_by_product ?: @{};
    root[@"qonv_store_to_qid"] = g_qonv_store_to_qid ?: @{};
    root[@"qonv_qid_to_entitlements"] = g_qonv_qid_to_entitlements ?: @{};
    if (g_adapty_profile_id.length > 0) root[@"adapty_profile_id"] = g_adapty_profile_id;
    if (g_adapty_customer_user_id.length > 0) root[@"adapty_customer_user_id"] = g_adapty_customer_user_id;
    if (g_rc_app_user_id.length > 0) root[@"rc_app_user_id"] = g_rc_app_user_id;
    if (g_apphud_user_id.length > 0) root[@"apphud_user_id"] = g_apphud_user_id;
    if (g_apphud_internal_id.length > 0) root[@"apphud_internal_id"] = g_apphud_internal_id;
    if (g_qonv_uid.length > 0) root[@"qonv_uid"] = g_qonv_uid;
    NSData *plistData = [NSPropertyListSerialization dataWithPropertyList:root
                                                                 format:NSPropertyListBinaryFormat_v1_0
                                                                options:0
                                                                  error:nil];
    if (plistData.length > 0) {
        [plistData writeToURL:persisted_purchases_url() atomically:YES];
    }
}

static void ensure_persisted_loaded_locked(void) {
    if (g_persisted_loaded) return;
    g_persisted_loaded = true;
    NSDictionary *root = [NSDictionary dictionaryWithContentsOfURL:persisted_purchases_url()];
    if (![root isKindOfClass:[NSDictionary class]]) return;

    if (!g_purchased_products) g_purchased_products = [NSMutableOrderedSet orderedSet];
    if (!g_active_purchases) g_active_purchases = [NSMutableOrderedSet orderedSet];
    if (!g_product_subs) g_product_subs = [NSMutableDictionary dictionary];
    if (!g_product_txids) g_product_txids = [NSMutableDictionary dictionary];
    if (!g_adapty_access_levels) g_adapty_access_levels = [NSMutableDictionary dictionary];
    if (!g_rc_entitlements_by_product) g_rc_entitlements_by_product = [NSMutableDictionary dictionary];
    if (!g_apphud_group_by_product) g_apphud_group_by_product = [NSMutableDictionary dictionary];
    if (!g_qonv_store_to_qid) g_qonv_store_to_qid = [NSMutableDictionary dictionary];
    if (!g_qonv_qid_to_entitlements) g_qonv_qid_to_entitlements = [NSMutableDictionary dictionary];

    id act = root[@"active_purchases"];
    if ([act isKindOfClass:[NSArray class]]) {
        for (id p in (NSArray *)act) {
            if ([p isKindOfClass:[NSString class]] && ((NSString *)p).length > 0) {
                [g_active_purchases addObject:p];
                [g_purchased_products addObject:p];
            }
        }
    }
    id subs = root[@"product_subs"];
    if ([subs isKindOfClass:[NSDictionary class]]) {
        [(NSDictionary *)subs enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
            (void)stop;
            if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSNumber class]]) {
                g_product_subs[k] = @([(NSNumber *)v boolValue]);
            }
        }];
    }
    id txids = root[@"product_txids"];
    if ([txids isKindOfClass:[NSDictionary class]]) {
        [(NSDictionary *)txids enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
            (void)stop;
            if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]] && ((NSString *)v).length > 0) {
                g_product_txids[k] = v;
            }
        }];
    }
    id als = root[@"adapty_access_levels"];
    if ([als isKindOfClass:[NSDictionary class]]) {
        [(NSDictionary *)als enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
            (void)stop;
            if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]] && ((NSString *)v).length > 0) {
                g_adapty_access_levels[k] = v;
            }
        }];
    }
    if ([root[@"adapty_profile_id"] isKindOfClass:[NSString class]] && ((NSString *)root[@"adapty_profile_id"]).length > 0) {
        g_adapty_profile_id = [root[@"adapty_profile_id"] copy];
    }
    if ([root[@"adapty_customer_user_id"] isKindOfClass:[NSString class]] && ((NSString *)root[@"adapty_customer_user_id"]).length > 0) {
        g_adapty_customer_user_id = [root[@"adapty_customer_user_id"] copy];
    }
    id rcEnts = root[@"rc_entitlements_by_product"];
    if ([rcEnts isKindOfClass:[NSDictionary class]]) {
        [(NSDictionary *)rcEnts enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
            (void)stop;
            if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSArray class]]) {
                NSMutableArray<NSString *> *clean = [NSMutableArray array];
                for (id e in (NSArray *)v) {
                    if ([e isKindOfClass:[NSString class]] && ((NSString *)e).length > 0) [clean addObject:e];
                }
                if (clean.count > 0) g_rc_entitlements_by_product[k] = [clean copy];
            }
        }];
    }
    if ([root[@"rc_app_user_id"] isKindOfClass:[NSString class]] && ((NSString *)root[@"rc_app_user_id"]).length > 0) {
        g_rc_app_user_id = [root[@"rc_app_user_id"] copy];
    }
    id ahGroups = root[@"apphud_group_by_product"];
    if ([ahGroups isKindOfClass:[NSDictionary class]]) {
        [(NSDictionary *)ahGroups enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
            (void)stop;
            if ([k isKindOfClass:[NSString class]] && ((NSString *)k).length > 0 &&
                [v isKindOfClass:[NSString class]] && ((NSString *)v).length > 0) {
                g_apphud_group_by_product[k] = v;
            }
        }];
    }
    if ([root[@"apphud_user_id"] isKindOfClass:[NSString class]] && ((NSString *)root[@"apphud_user_id"]).length > 0) {
        g_apphud_user_id = [root[@"apphud_user_id"] copy];
    }
    if ([root[@"apphud_internal_id"] isKindOfClass:[NSString class]] && ((NSString *)root[@"apphud_internal_id"]).length > 0) {
        g_apphud_internal_id = [root[@"apphud_internal_id"] copy];
    }
    if ([root[@"qonv_uid"] isKindOfClass:[NSString class]] && ((NSString *)root[@"qonv_uid"]).length > 0) {
        g_qonv_uid = [root[@"qonv_uid"] copy];
    }
    id qStore = root[@"qonv_store_to_qid"];
    if ([qStore isKindOfClass:[NSDictionary class]]) {
        [(NSDictionary *)qStore enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
            (void)stop;
            if ([k isKindOfClass:[NSString class]] && ((NSString *)k).length > 0 &&
                [v isKindOfClass:[NSString class]] && ((NSString *)v).length > 0) {
                g_qonv_store_to_qid[k] = v;
            }
        }];
    }
    id qEnts = root[@"qonv_qid_to_entitlements"];
    if ([qEnts isKindOfClass:[NSDictionary class]]) {
        [(NSDictionary *)qEnts enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
            (void)stop;
            if ([k isKindOfClass:[NSString class]] && ((NSString *)k).length > 0 &&
                [v isKindOfClass:[NSArray class]]) {
                NSMutableArray<NSString *> *clean = [NSMutableArray array];
                for (id e in (NSArray *)v) {
                    if ([e isKindOfClass:[NSString class]] && ((NSString *)e).length > 0) [clean addObject:e];
                }
                if (clean.count > 0) g_qonv_qid_to_entitlements[k] = [clean copy];
            }
        }];
    }
}

static BOOL is_subscription_locked(NSString *productId) {
    if (!productId) return NO;
    if (g_product_subs[productId]) {
        return [g_product_subs[productId] boolValue];
    }
    NSString *low = [productId lowercaseString];
    return ([low containsString:@"sub"] || [low containsString:@"month"] ||
            [low containsString:@"year"] || [low containsString:@"annual"] ||
            [low containsString:@"week"] || [low containsString:@"vip"]);
}

static NSArray<NSString *> *active_or_known_products_locked(NSString *fallback) {
    ensure_persisted_loaded_locked();
    if (g_active_purchases && g_active_purchases.count > 0) {
        return [g_active_purchases array];
    }
    if (g_purchased_products && g_purchased_products.count > 0) {
        return [g_purchased_products array];
    }
    return fallback ? @[fallback] : @[];
}

void sn_receipt_record_product(NSString *productId, BOOL isSubscription, NSDecimalNumber *price) {
    (void)price;
    if (!productId || productId.length == 0) return;
    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    if (!g_purchased_products) g_purchased_products = [NSMutableOrderedSet orderedSet];
    if (!g_product_subs) g_product_subs = [NSMutableDictionary dictionary];
    [g_purchased_products addObject:productId];
    if (isSubscription) {
        g_product_subs[productId] = @YES;
    } else if (!g_product_subs[productId]) {
        g_product_subs[productId] = @NO;
    }
    (void)txid_for_product_locked(productId);
    os_unfair_lock_unlock(&g_rcpt_lock);
}

void sn_receipt_mark_active_purchase(NSString *productId, BOOL isSubscription, NSString *transactionId) {
    if (!productId || productId.length == 0) return;
    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    if (!g_purchased_products) g_purchased_products = [NSMutableOrderedSet orderedSet];
    if (!g_active_purchases) g_active_purchases = [NSMutableOrderedSet orderedSet];
    if (!g_product_subs) g_product_subs = [NSMutableDictionary dictionary];
    if (!g_product_txids) g_product_txids = [NSMutableDictionary dictionary];
    [g_purchased_products addObject:productId];
    [g_active_purchases addObject:productId];
    if (isSubscription) {
        g_product_subs[productId] = @YES;
    } else if (!g_product_subs[productId]) {
        g_product_subs[productId] = @NO;
    }
    if (transactionId.length > 0) {
        g_product_txids[productId] = [transactionId copy];
    } else {
        (void)txid_for_product_locked(productId);
    }
    save_persisted_state_locked();
    os_unfair_lock_unlock(&g_rcpt_lock);
}

NSArray<NSString *> *sn_receipt_known_products(void) {
    os_unfair_lock_lock(&g_rcpt_lock);
    NSArray<NSString *> *arr = active_or_known_products_locked(nil);
    os_unfair_lock_unlock(&g_rcpt_lock);
    return arr;
}

BOOL sn_receipt_is_subscription(NSString *productId) {
    if (!productId) return NO;
    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    BOOL sub = is_subscription_locked(productId);
    os_unfair_lock_unlock(&g_rcpt_lock);
    return sub;
}

NSData *sn_receipt_generate_pkcs7(NSString *extraProductId) {
    if (extraProductId && extraProductId.length > 0) {
        sn_receipt_record_product(extraProductId, sn_receipt_is_subscription(extraProductId), nil);
    }

    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_crypto_identity_locked();
    if (!g_priv_key || !g_cert_der) {
        os_unfair_lock_unlock(&g_rcpt_lock);
        return nil;
    }

    NSBundle *mb = [NSBundle mainBundle];
    NSString *bid = mb.bundleIdentifier ?: @"com.example.app";
    id rawVer = [mb objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    NSString *ver = [rawVer isKindOfClass:[NSString class]] ? (NSString *)rawVer : @"1.0";
    NSUUID *idfv = [UIDevice currentDevice].identifierForVendor ?: [NSUUID UUID];
    uuid_t guidBytes;
    [idfv getUUIDBytes:guidBytes];

    const char *bidC = [bid UTF8String];
    CC_SHA1_CTX sha1Ctx;
    uint8_t sha1Out[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1_Init(&sha1Ctx);
    CC_SHA1_Update(&sha1Ctx, guidBytes, sizeof(guidBytes));
    CC_SHA1_Update(&sha1Ctx, g_opaque, sizeof(g_opaque));
    CC_SHA1_Update(&sha1Ctx, bidC, (CC_LONG)strlen(bidC));
    CC_SHA1_Final(sha1Out, &sha1Ctx);

    NSDate *now = [NSDate date];
    NSDate *future = [now dateByAddingTimeInterval:365.0 * 24.0 * 3600.0];
    NSString *nowStr = rfc3339_from_date(now);
    NSString *expStr = rfc3339_from_date(future);

    NSArray<NSString *> *prods = active_or_known_products_locked(nil);
    size_t count = prods.count;
    sn_inapp_item_t *items = count ? (sn_inapp_item_t *)calloc(count, sizeof(sn_inapp_item_t)) : NULL;
    NSMutableArray<NSString *> *keepStrings = [NSMutableArray arrayWithCapacity:count * 2];

    for (size_t i = 0; i < count; i++) {
        NSString *pid = prods[i];
        NSString *tx = txid_for_product_locked(pid);
        BOOL isSub = is_subscription_locked(pid);
        [keepStrings addObject:pid];
        [keepStrings addObject:tx];
        items[i].product_id = [pid UTF8String];
        items[i].transaction_id = [tx UTF8String];
        items[i].original_transaction_id = [tx UTF8String];
        items[i].purchase_date_rfc3339 = [nowStr UTF8String];
        items[i].original_purchase_date_rfc3339 = [nowStr UTF8String];
        items[i].expires_date_rfc3339 = isSub ? [expStr UTF8String] : NULL;
        items[i].quantity = 1ULL;
    }

    sn_receipt_spec_t spec = {
        .bundle_id = bidC,
        .app_version = [ver UTF8String],
        .original_app_version = [ver UTF8String],
        .creation_date_rfc3339 = [nowStr UTF8String],
        .opaque_value = g_opaque,
        .opaque_len = sizeof(g_opaque),
        .sha1_hash = sha1Out,
        .sha1_len = sizeof(sha1Out),
        .items = items,
        .item_count = count,
    };

    sn_buf_t payload, pkcs7;
    sn_buf_init(&payload, 512U);
    sn_buf_init(&pkcs7, 1536U);

    NSData *res = nil;
    if (sn_build_receipt_payload(&payload, &spec) &&
        sn_build_pkcs7_signed_data(&pkcs7, payload.data, payload.len,
                                   (const uint8_t *)g_cert_der.bytes, g_cert_der.length,
                                   g_cert_serial, "Apple iTunes Store Receipt",
                                   ecdsa_sign_callback, NULL)) {
        res = [NSData dataWithBytes:pkcs7.data length:pkcs7.len];
    }

    sn_buf_free(&payload);
    sn_buf_free(&pkcs7);
    free(items);
    (void)keepStrings;
    os_unfair_lock_unlock(&g_rcpt_lock);
    return res;
}

static NSURL *fallback_receipt_file_url(void) {
    return [fallback_storekit_dir_url() URLByAppendingPathComponent:@"vsp_receipt"];
}

NSURL *sn_receipt_ensure_file_url(NSString *extraProductId) {
    NSData *p7 = sn_receipt_generate_pkcs7(extraProductId);
    NSURL *url = fallback_receipt_file_url();
    if (p7 && url) {
        [p7 writeToURL:url atomically:YES];
    }
    return url;
}

NSString *sn_receipt_generate_jws(NSString *productId,
                                  NSString *transactionId,
                                  NSString *originalTxId,
                                  BOOL isSubscription) {
    return sn_receipt_generate_jws_with_token(productId, transactionId, originalTxId, isSubscription, nil);
}

static NSString *sign_es256_jws_locked(NSDictionary *pay) {
    ensure_crypto_identity_locked();
    if (!g_priv_key || !g_cert_der || !pay) {
        return nil;
    }

    NSString *x5c0 = [g_cert_der base64EncodedStringWithOptions:0];
    NSDictionary *hdr = @{
        @"alg": @"ES256",
        @"x5c": @[x5c0 ?: @""],
    };

    NSData *hdrJson = [NSJSONSerialization dataWithJSONObject:hdr options:NSJSONWritingWithoutEscapingSlashes error:nil];
    NSData *payJson = [NSJSONSerialization dataWithJSONObject:pay options:NSJSONWritingWithoutEscapingSlashes error:nil];
    if (!hdrJson || !payJson) {
        return nil;
    }
    if (sn_config_get()->debug_log) {
        NSString *pstr = [[NSString alloc] initWithData:payJson encoding:NSUTF8StringEncoding];
        sn_logf("SK2", "JWS payload=%s", [pstr UTF8String]);
    }

    sn_buf_t b64h, b64p, b64s;
    sn_buf_init(&b64h, hdrJson.length * 2U);
    sn_buf_init(&b64p, payJson.length * 2U);
    sn_buf_init(&b64s, 128U);

    sn_base64_encode(&b64h, (const uint8_t *)hdrJson.bytes, hdrJson.length, true);
    sn_base64_encode(&b64p, (const uint8_t *)payJson.bytes, payJson.length, true);

    NSMutableData *signingInput = [NSMutableData dataWithCapacity:b64h.len + 1U + b64p.len];
    [signingInput appendBytes:b64h.data length:b64h.len];
    [signingInput appendBytes:"." length:1];
    [signingInput appendBytes:b64p.data length:b64p.len];

    CFErrorRef err = NULL;
    NSData *derSig = (__bridge_transfer NSData *)SecKeyCreateSignature(
        g_priv_key,
        kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
        (__bridge CFDataRef)signingInput,
        &err);
    if (err) CFRelease(err);

    NSString *result = nil;
    uint8_t raw64[64];
    if (derSig && sn_ecdsa_der_to_raw64((const uint8_t *)derSig.bytes, derSig.length, raw64)) {
        if (sn_base64_encode(&b64s, raw64, sizeof(raw64), true)) {
            NSString *hs = [[NSString alloc] initWithBytes:b64h.data length:b64h.len encoding:NSUTF8StringEncoding];
            NSString *ps = [[NSString alloc] initWithBytes:b64p.data length:b64p.len encoding:NSUTF8StringEncoding];
            NSString *ss = [[NSString alloc] initWithBytes:b64s.data length:b64s.len encoding:NSUTF8StringEncoding];
            result = [NSString stringWithFormat:@"%@.%@.%@", hs, ps, ss];
        }
    }

    sn_buf_free(&b64h);
    sn_buf_free(&b64p);
    sn_buf_free(&b64s);
    return result;
}

static void add_device_verification_fields(NSMutableDictionary *pay) {
    NSUUID *nonceUUID = [NSUUID UUID];
    NSUUID *vendorUUID = [[UIDevice currentDevice] identifierForVendor];
    if (nonceUUID && vendorUUID) {
        NSString *nonceLower = [[nonceUUID UUIDString] lowercaseString];
        NSString *vendorLower = [[vendorUUID UUIDString] lowercaseString];
        NSString *combined = [nonceLower stringByAppendingString:vendorLower];
        NSData *combData = [combined dataUsingEncoding:NSUTF8StringEncoding];
        if (combData.length > 0) {
            uint8_t dig[CC_SHA384_DIGEST_LENGTH];
            CC_SHA384(combData.bytes, (CC_LONG)combData.length, dig);
            NSData *dvData = [NSData dataWithBytes:dig length:sizeof(dig)];
            pay[@"deviceVerificationNonce"] = nonceLower;
            pay[@"deviceVerification"] = [dvData base64EncodedStringWithOptions:0];
        }
    }
}

NSString *sn_receipt_generate_jws_with_token(NSString *productId,
                                             NSString *transactionId,
                                             NSString *originalTxId,
                                             BOOL isSubscription,
                                             NSString *appAccountToken) {
    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_crypto_identity_locked();
    if (!g_priv_key || !g_cert_der) {
        os_unfair_lock_unlock(&g_rcpt_lock);
        return nil;
    }

    long long nowMs = (long long)([[NSDate date] timeIntervalSince1970] * 1000.0);
    long long expMs = nowMs + 365LL * 24LL * 3600LL * 1000LL;
    NSString *bid = [[NSBundle mainBundle] bundleIdentifier] ?: @"com.example.app";
    NSString *tx = transactionId ?: txid_for_product_locked(productId ?: @"pro");
    NSString *origTx = originalTxId ?: tx;

    NSMutableDictionary *pay = [@{
        @"transactionId": tx,
        @"originalTransactionId": origTx,
        @"appTransactionId": @"704416283118824",
        @"bundleId": bid,
        @"productId": productId ?: @"pro",
        @"purchaseDate": @(nowMs),
        @"originalPurchaseDate": @(nowMs),
        @"quantity": @1,
        @"type": isSubscription ? @"Auto-Renewable Subscription" : @"Non-Consumable",
        @"inAppOwnershipType": @"PURCHASED",
        @"signedDate": @(nowMs),
        @"environment": @"Production",
        @"transactionReason": @"PURCHASE",
        @"storefront": @"USA",
        @"storefrontId": @"143441",
        @"currency": @"USD",
    } mutableCopy];
    if (isSubscription) {
        pay[@"expiresDate"] = @(expMs);
        pay[@"subscriptionGroupIdentifier"] = @"20456789";
        pay[@"webOrderLineItemId"] = @"2000000099112233";
        pay[@"isUpgraded"] = @NO;
    }
    if (appAccountToken.length > 0) {
        pay[@"appAccountToken"] = appAccountToken;
    }
    add_device_verification_fields(pay);

    NSString *result = sign_es256_jws_locked(pay);
    os_unfair_lock_unlock(&g_rcpt_lock);
    return result;
}

NSString *sn_receipt_generate_app_transaction_jws(void) {
    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_crypto_identity_locked();
    if (!g_priv_key || !g_cert_der) {
        os_unfair_lock_unlock(&g_rcpt_lock);
        return nil;
    }
    NSBundle *mb = [NSBundle mainBundle];
    NSString *bid = mb.bundleIdentifier ?: @"com.example.app";
    id rawVer = [mb objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    NSString *appVer = [rawVer isKindOfClass:[NSString class]] ? (NSString *)rawVer : @"1.0";
    long long nowMs = (long long)([[NSDate date] timeIntervalSince1970] * 1000.0);
    long long origMs = nowMs - 86400LL * 1000LL;

    NSMutableDictionary *pay = [@{
        @"appTransactionId": @"704416283118824",
        @"bundleId": bid,
        @"applicationVersion": appVer,
        @"originalApplicationVersion": appVer,
        @"originalPurchaseDate": @(origMs),
        @"receiptCreationDate": @(nowMs),
        @"receiptType": @"Production",
        @"signedDate": @(nowMs),
        @"environment": @"Production",
        @"storefront": @"USA",
        @"storefrontId": @"143441",
    } mutableCopy];
    add_device_verification_fields(pay);

    NSString *result = sign_es256_jws_locked(pay);
    os_unfair_lock_unlock(&g_rcpt_lock);
    return result;
}

NSData *sn_receipt_build_verify_json(NSData *requestBody) {
    (void)requestBody;
    NSBundle *mb = [NSBundle mainBundle];
    NSString *bid = mb.bundleIdentifier ?: @"com.example.app";
    id rawVer = [mb objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    NSString *ver = [rawVer isKindOfClass:[NSString class]] ? (NSString *)rawVer : @"1.0";

    NSDate *now = [NSDate date];
    NSDate *exp = [now dateByAddingTimeInterval:365.0 * 24.0 * 3600.0];
    NSString *nowMs = nil, *nowGmt = nil, *expMs = nil, *expGmt = nil;
    apple_ms_date_from_date(now, &nowMs, &nowGmt);
    apple_ms_date_from_date(exp, &expMs, &expGmt);

    NSArray<NSString *> *prods = sn_receipt_known_products();
    if (prods.count == 0) {
        prods = @[@"pro"];
    }

    NSMutableArray *inApp = [NSMutableArray arrayWithCapacity:prods.count];
    NSMutableArray *pending = [NSMutableArray array];
    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    for (NSString *pid in prods) {
        NSString *tx = txid_for_product_locked(pid);
        BOOL isSub = is_subscription_locked(pid);
        NSMutableDictionary *entry = [@{
            @"quantity": @"1",
            @"product_id": pid,
            @"transaction_id": tx,
            @"original_transaction_id": tx,
            @"purchase_date": nowGmt,
            @"purchase_date_ms": nowMs,
            @"purchase_date_pst": nowGmt,
            @"original_purchase_date": nowGmt,
            @"original_purchase_date_ms": nowMs,
            @"original_purchase_date_pst": nowGmt,
            @"is_trial_period": @"false",
            @"in_app_ownership_type": @"PURCHASED",
        } mutableCopy];
        if (isSub) {
            entry[@"expires_date"] = expGmt;
            entry[@"expires_date_ms"] = expMs;
            entry[@"expires_date_pst"] = expGmt;
            entry[@"is_in_intro_offer_period"] = @"false";
            entry[@"subscription_group_identifier"] = @"20456789";
            [pending addObject:@{
                @"auto_renew_product_id": pid,
                @"product_id": pid,
                @"original_transaction_id": tx,
                @"auto_renew_status": @"1",
                @"is_in_billing_retry_period": @"0",
            }];
        }
        [inApp addObject:entry];
    }
    os_unfair_lock_unlock(&g_rcpt_lock);

    NSData *latestP7 = sn_receipt_generate_pkcs7(nil);
    NSString *latestB64 = latestP7 ? [latestP7 base64EncodedStringWithOptions:0] : @"";

    NSDictionary *resp = @{
        @"status": @0,
        @"environment": @"Production",
        @"receipt": @{
            @"receipt_type": @"Production",
            @"bundle_id": bid,
            @"application_version": ver,
            @"original_application_version": ver,
            @"receipt_creation_date": nowGmt,
            @"receipt_creation_date_ms": nowMs,
            @"receipt_creation_date_pst": nowGmt,
            @"request_date": nowGmt,
            @"request_date_ms": nowMs,
            @"request_date_pst": nowGmt,
            @"in_app": inApp,
        },
        @"latest_receipt": latestB64,
        @"latest_receipt_info": inApp,
        @"pending_renewal_info": pending,
    };
    return [NSJSONSerialization dataWithJSONObject:resp options:0 error:nil];
}

/* Hooks: NSBundle appStoreReceiptURL, SecTrustEvaluateWithError, NSURLSession /verifyReceipt */
static NSURL *(*orig_appStoreReceiptURL)(id, SEL) = NULL;
static BOOL (*orig_SecTrustEvaluateWithError)(SecTrustRef, CFErrorRef *) = NULL;
static OSStatus (*orig_SecTrustEvaluate)(SecTrustRef, SecTrustResultType *) = NULL;
static BOOL (*orig_SecTrustEvaluateAsyncWithError)(SecTrustRef, dispatch_queue_t, void (^)(SecTrustRef, bool, CFErrorRef)) = NULL;

static id (*orig_dataTaskWithRequest_ch)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)) = NULL;
static id (*orig_dataTaskWithRequest)(id, SEL, NSURLRequest *) = NULL;
static id (*orig_dataTaskWithURL_ch)(id, SEL, NSURL *, void (^)(NSData *, NSURLResponse *, NSError *)) = NULL;
static id (*orig_uploadTaskWithRequest_fromData_ch)(id, SEL, NSURLRequest *, NSData *, void (^)(NSData *, NSURLResponse *, NSError *)) = NULL;
static id (*orig_uploadTaskWithRequest_fromData)(id, SEL, NSURLRequest *, NSData *) = NULL;

static const char kSnVerifyHandlerKey = 0;
static const char kSnVerifyBodyKey = 0;
static const char kSnVerifyUrlKey = 0;
static const char kSnVerifySessionKey = 0;
static const char kSnVerifyReqKey = 0;
static const char kSnVerifyStateKey = 0;
static const char kSnVerifyProgressKey = 0;
static const char kSnVerifyTaskIdKey = 0;
static _Atomic NSUInteger g_fake_task_seq = 99001U;

static Class g_fake_task_cls = Nil;

static BOOL is_adapty_host(NSString *host) {
    return host && ([host containsString:@"adaptytech.com"] || [host containsString:@"adapty.io"]);
}

static BOOL is_adapty_products_url(NSURL *url) {
    if (!url) return NO;
    NSString *h = [[url host] lowercaseString] ?: @"";
    NSString *p = [[url path] lowercaseString] ?: @"";
    return is_adapty_host(h) && [p containsString:@"/products/app_store"];
}

static BOOL is_adapty_validate_url(NSURL *url) {
    if (!url) return NO;
    NSString *h = [[url host] lowercaseString] ?: @"";
    NSString *p = [[url path] lowercaseString] ?: @"";
    return is_adapty_host(h) && [p containsString:@"/sdk/purchase/app-store/"] && [p containsString:@"/validate"];
}

static BOOL is_adapty_profile_url(NSURL *url) {
    if (!url) return NO;
    NSString *h = [[url host] lowercaseString] ?: @"";
    NSString *p = [[url path] lowercaseString] ?: @"";
    if (!is_adapty_host(h) || ![p containsString:@"/sdk/analytics/profiles/"]) return NO;
    NSArray<NSString *> *parts = [p pathComponents];
    for (NSUInteger i = 0; i + 1 < parts.count; i++) {
        if ([parts[i] isEqualToString:@"profiles"] && parts[i + 1].length >= 16) {
            return (i + 2 == parts.count) || (i + 3 == parts.count && [parts[i + 2] isEqualToString:@"/"]);
        }
    }
    return NO;
}

static NSString *adapty_iso_string(NSDate *date) {
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    df.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
    df.dateFormat = @"yyyy-MM-dd'T'HH:mm:ss.SSS'Z'";
    return [df stringFromDate:date] ?: @"2026-12-26T00:00:00.000Z";
}

static void read_adapty_cached_defaults(NSString **outPid, NSString **outCustId, uint64_t *outTsMs) {
    id raw = [[NSUserDefaults standardUserDefaults] objectForKey:@"AdaptySDK_Purchaser_Info"];
    NSDictionary *dict = nil;
    if ([raw isKindOfClass:[NSData class]]) {
        id j = [NSJSONSerialization JSONObjectWithData:(NSData *)raw options:0 error:nil];
        if ([j isKindOfClass:[NSDictionary class]]) dict = (NSDictionary *)j;
    } else if ([raw isKindOfClass:[NSDictionary class]]) {
        dict = (NSDictionary *)raw;
    }
    if (!dict) return;
    NSDictionary *v = [dict[@"v"] isKindOfClass:[NSDictionary class]] ? dict[@"v"] : dict;
    if (outPid && !*outPid && [v[@"profile_id"] isKindOfClass:[NSString class]]) {
        NSString *p = v[@"profile_id"];
        if (p.length >= 16) *outPid = p;
    }
    if (outCustId && !*outCustId && [v[@"customer_user_id"] isKindOfClass:[NSString class]]) {
        NSString *c = v[@"customer_user_id"];
        if (c.length > 0) *outCustId = c;
    }
    if (outTsMs && [v[@"timestamp"] isKindOfClass:[NSNumber class]]) {
        uint64_t ts = [(NSNumber *)v[@"timestamp"] unsignedLongLongValue];
        if (ts > *outTsMs) *outTsMs = ts;
    }
}

static void record_adapty_profile_id_from_url(NSURL *url, NSURLRequest *req) {
    NSString *cand = nil;
    NSString *hdrPid = [req valueForHTTPHeaderField:@"adapty-sdk-profile-id"];
    if (hdrPid.length >= 16) cand = hdrPid;
    if (!cand && url) {
        NSArray<NSString *> *parts = [[url path] pathComponents];
        for (NSUInteger i = 0; i + 1 < parts.count; i++) {
            if ([parts[i] isEqualToString:@"profiles"] && parts[i + 1].length >= 16) {
                cand = parts[i + 1];
                break;
            }
        }
    }
    NSString *custCand = [req valueForHTTPHeaderField:@"adapty-sdk-customer-user-id"];
    if (custCand.length == 0) custCand = nil;
    if (cand.length > 0 || custCand.length > 0) {
        os_unfair_lock_lock(&g_rcpt_lock);
        ensure_persisted_loaded_locked();
        BOOL changed = NO;
        if (cand.length > 0 && ![cand isEqualToString:g_adapty_profile_id]) {
            g_adapty_profile_id = [cand copy];
            changed = YES;
        }
        if (custCand.length > 0 && ![custCand isEqualToString:g_adapty_customer_user_id]) {
            g_adapty_customer_user_id = [custCand copy];
            changed = YES;
        }
        if (changed && g_active_purchases.count > 0) {
            save_persisted_state_locked();
        }
        os_unfair_lock_unlock(&g_rcpt_lock);
    }
}

static void learn_adapty_products(NSData *data) {
    if (!data || data.length == 0) return;
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) return;
    id arr = ((NSDictionary *)obj)[@"data"];
    if (![arr isKindOfClass:[NSArray class]]) return;
    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    if (!g_adapty_access_levels) g_adapty_access_levels = [NSMutableDictionary dictionary];
    if (!g_rc_entitlements_by_product) g_rc_entitlements_by_product = [NSMutableDictionary dictionary];
    BOOL changed = NO;
    for (id item in (NSArray *)arr) {
        if (![item isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary *d = (NSDictionary *)item;
        NSString *vid = [d[@"vendor_product_id"] isKindOfClass:[NSString class]] ? d[@"vendor_product_id"] : nil;
        NSString *alid = [d[@"access_level_id"] isKindOfClass:[NSString class]] ? d[@"access_level_id"] : nil;
        NSString *ptype = [d[@"product_type"] isKindOfClass:[NSString class]] ? [d[@"product_type"] lowercaseString] : nil;
        if (vid.length > 0 && alid.length > 0 && ![alid isEqualToString:g_adapty_access_levels[vid]]) {
            g_adapty_access_levels[vid] = alid;
            changed = YES;
        }
        if (vid.length > 0 && ptype.length > 0) {
            if (!g_product_subs) g_product_subs = [NSMutableDictionary dictionary];
            if (([ptype containsString:@"week"] || [ptype containsString:@"month"] ||
                 [ptype containsString:@"year"] || [ptype containsString:@"annual"] ||
                 [ptype containsString:@"sub"]) && ![g_product_subs[vid] boolValue]) {
                g_product_subs[vid] = @YES;
                changed = YES;
            }
        }
    }
    if (changed && g_active_purchases.count > 0) {
        save_persisted_state_locked();
    }
    os_unfair_lock_unlock(&g_rcpt_lock);
}

static NSData *build_adapty_profile_json(NSURLRequest *req, NSURL *url, NSData *body) {
    record_adapty_profile_id_from_url(url, req);

    NSString *reqPid = nil;
    NSString *reqOrigTx = nil;
    NSString *reqCustId = nil;
    if (body.length > 0) {
        id j = [NSJSONSerialization JSONObjectWithData:body options:0 error:nil];
        if ([j isKindOfClass:[NSDictionary class]]) {
            NSDictionary *d = [((NSDictionary *)j)[@"data"] isKindOfClass:[NSDictionary class]] ? ((NSDictionary *)j)[@"data"] : (NSDictionary *)j;
            NSDictionary *attr = [d[@"attributes"] isKindOfClass:[NSDictionary class]] ? d[@"attributes"] : d;
            if ([attr[@"vendor_product_id"] isKindOfClass:[NSString class]]) reqPid = attr[@"vendor_product_id"];
            else if ([attr[@"product_id"] isKindOfClass:[NSString class]]) reqPid = attr[@"product_id"];
            if ([attr[@"original_transaction_id"] isKindOfClass:[NSString class]]) reqOrigTx = attr[@"original_transaction_id"];
            else if ([attr[@"vendor_original_transaction_id"] isKindOfClass:[NSString class]]) reqOrigTx = attr[@"vendor_original_transaction_id"];
            if ([attr[@"customer_user_id"] isKindOfClass:[NSString class]] && ((NSString *)attr[@"customer_user_id"]).length > 0) {
                reqCustId = attr[@"customer_user_id"];
            }
            if ([d[@"id"] isKindOfClass:[NSString class]] && ((NSString *)d[@"id"]).length >= 16) {
                os_unfair_lock_lock(&g_rcpt_lock);
                g_adapty_profile_id = [d[@"id"] copy];
                os_unfair_lock_unlock(&g_rcpt_lock);
            }
        }
    }
    if (reqPid.length > 0) {
        sn_receipt_mark_active_purchase(reqPid, sn_receipt_is_subscription(reqPid), reqOrigTx);
    }

    NSString *cachedPid = nil;
    NSString *cachedCustId = nil;
    uint64_t cachedTsMs = 0;
    read_adapty_cached_defaults(&cachedPid, &cachedCustId, &cachedTsMs);

    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    if (reqCustId.length > 0) g_adapty_customer_user_id = [reqCustId copy];
    if (g_adapty_profile_id.length == 0 && cachedPid.length > 0) g_adapty_profile_id = [cachedPid copy];
    if (g_adapty_customer_user_id.length == 0 && cachedCustId.length > 0) g_adapty_customer_user_id = [cachedCustId copy];
    NSString *profileId = g_adapty_profile_id.length > 0 ? g_adapty_profile_id : [[[NSUUID UUID] UUIDString] lowercaseString];
    NSString *customerUserId = g_adapty_customer_user_id;
    uint64_t tsMs = (uint64_t)([[NSDate date] timeIntervalSince1970] * 1000.0);
    if (cachedTsMs >= tsMs) tsMs = cachedTsMs + 1000ULL;
    if (g_adapty_last_ts_ms >= tsMs) tsMs = g_adapty_last_ts_ms + 1ULL;
    g_adapty_last_ts_ms = tsMs;
    NSArray<NSString *> *prods = active_or_known_products_locked(@"pro");
    NSDictionary *alMap = g_adapty_access_levels ? [g_adapty_access_levels copy] : @{};
    NSMutableDictionary *accessLevels = [NSMutableDictionary dictionary];
    NSMutableDictionary *subscriptions = [NSMutableDictionary dictionary];
    NSMutableDictionary *nonSubscriptions = [NSMutableDictionary dictionary];

    NSDate *now = [NSDate date];
    NSDate *exp = [now dateByAddingTimeInterval:365.0 * 24.0 * 3600.0];
    NSString *nowIso = adapty_iso_string(now);
    NSString *expIso = adapty_iso_string(exp);

    for (NSString *pid in prods) {
        NSString *tx = txid_for_product_locked(pid);
        BOOL isSub = is_subscription_locked(pid);
        NSString *alId = [alMap[pid] isKindOfClass:[NSString class]] ? alMap[pid] : @"premium";

        NSMutableDictionary *al = [@{
            @"id": alId,
            @"is_active": @YES,
            @"vendor_product_id": pid,
            @"store": @"app_store",
            @"activated_at": nowIso,
            @"renewed_at": nowIso,
            @"is_lifetime": (!isSub ? @YES : @NO),
            @"is_in_grace_period": @NO,
            @"will_renew": (isSub ? @YES : @NO),
            @"is_refund": @NO,
            @"active_introductory_offer_type": [NSNull null],
            @"active_promotional_offer_type": [NSNull null],
            @"active_promotional_offer_id": [NSNull null],
            @"offer_id": [NSNull null],
            @"unsubscribed_at": [NSNull null],
            @"billing_issue_detected_at": [NSNull null],
            @"starts_at": [NSNull null],
            @"cancellation_reason": [NSNull null],
        } mutableCopy];
        al[@"expires_at"] = isSub ? expIso : [NSNull null];
        accessLevels[alId] = al;

        if (isSub) {
            subscriptions[pid] = @{
                @"is_active": @YES,
                @"vendor_product_id": pid,
                @"vendor_transaction_id": tx,
                @"vendor_original_transaction_id": tx,
                @"store": @"app_store",
                @"activated_at": nowIso,
                @"renewed_at": nowIso,
                @"expires_at": expIso,
                @"starts_at": [NSNull null],
                @"is_lifetime": @NO,
                @"is_sandbox": @NO,
                @"is_in_grace_period": @NO,
                @"will_renew": @YES,
                @"is_refund": @NO,
                @"active_introductory_offer_type": [NSNull null],
                @"active_promotional_offer_type": [NSNull null],
                @"active_promotional_offer_id": [NSNull null],
                @"offer_id": [NSNull null],
                @"unsubscribed_at": [NSNull null],
                @"billing_issue_detected_at": [NSNull null],
                @"cancellation_reason": [NSNull null],
            };
        } else {
            nonSubscriptions[pid] = @[@{
                @"purchase_id": [[NSUUID UUID] UUIDString],
                @"vendor_product_id": pid,
                @"vendor_transaction_id": tx,
                @"store": @"app_store",
                @"purchased_at": nowIso,
                @"is_consumable": @NO,
                @"is_sandbox": @NO,
                @"is_refund": @NO,
            }];
        }
    }
    os_unfair_lock_unlock(&g_rcpt_lock);

    NSDictionary *resp = @{
        @"data": @{
            @"profile_id": profileId,
            @"customer_user_id": customerUserId ?: [NSNull null],
            @"segment_hash": @"not_implemented",
            @"custom_attributes": @{},
            @"paid_access_levels": accessLevels,
            @"subscriptions": subscriptions,
            @"non_subscriptions": nonSubscriptions,
            @"timestamp": @(tsMs),
            @"is_test_user": @NO,
        }
    };
    return [NSJSONSerialization dataWithJSONObject:resp options:0 error:nil];
}

static BOOL is_rc_host(NSString *host) {
    return host && [host containsString:@"revenuecat.com"];
}

static BOOL is_rc_mapping_url(NSURL *url) {
    if (!url) return NO;
    NSString *h = [[url host] lowercaseString] ?: @"";
    NSString *p = [[url path] lowercaseString] ?: @"";
    return is_rc_host(h) && [p containsString:@"/v1/product_entitlement_mapping"];
}

static BOOL is_rc_receipts_url(NSURL *url) {
    if (!url) return NO;
    NSString *h = [[url host] lowercaseString] ?: @"";
    NSString *p = [[url path] lowercaseString] ?: @"";
    return is_rc_host(h) && ([p isEqualToString:@"/v1/receipts"] || [p isEqualToString:@"/v1/receipts/"]);
}

static BOOL is_rc_subscriber_url(NSURL *url) {
    if (!url) return NO;
    NSString *h = [[url host] lowercaseString] ?: @"";
    NSString *p = [[url path] lowercaseString] ?: @"";
    if (!is_rc_host(h) || ![p hasPrefix:@"/v1/subscribers/"]) return NO;
    NSArray<NSString *> *parts = [p pathComponents];
    if (parts.count < 4 || ![parts[1] isEqualToString:@"v1"] || ![parts[2] isEqualToString:@"subscribers"]) return NO;
    NSString *uid = parts[3];
    if (uid.length == 0 || [uid isEqualToString:@"/"]) return NO;
    return (parts.count == 4) || (parts.count == 5 && [parts[4] isEqualToString:@"/"]);
}

static NSString *extract_rc_uid_from_url(NSURL *url) {
    if (!url) return nil;
    NSString *h = [[url host] lowercaseString] ?: @"";
    if (!is_rc_host(h)) return nil;
    NSArray<NSString *> *parts = [[url path] pathComponents];
    if (parts.count >= 4 && [parts[1] isEqualToString:@"v1"] && [parts[2] isEqualToString:@"subscribers"]) {
        NSString *uid = parts[3];
        if (uid.length > 0 && ![uid isEqualToString:@"identify"] && ![uid isEqualToString:@"/"]) {
            return uid;
        }
    }
    return nil;
}

static void record_rc_user_id_from_url(NSURL *url) {
    NSString *uid = extract_rc_uid_from_url(url);
    if (uid.length == 0) return;
    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    if (![uid isEqualToString:g_rc_app_user_id]) {
        g_rc_app_user_id = [uid copy];
        if (g_active_purchases.count > 0) save_persisted_state_locked();
    }
    os_unfair_lock_unlock(&g_rcpt_lock);
}

static void merge_rc_mapping_dict_locked(NSDictionary *mapping, BOOL fromApi, BOOL *outChanged) {
    if (![mapping isKindOfClass:[NSDictionary class]]) return;
    if (!g_rc_entitlements_by_product) g_rc_entitlements_by_product = [NSMutableDictionary dictionary];
    [mapping enumerateKeysAndObjectsUsingBlock:^(id key, id val, BOOL *stop) {
        (void)stop;
        if (![key isKindOfClass:[NSString class]] || ((NSString *)key).length == 0) return;
        NSArray *rawEnts = nil;
        if (fromApi && [val isKindOfClass:[NSDictionary class]]) {
            rawEnts = ((NSDictionary *)val)[@"entitlements"];
        } else if (!fromApi && [val isKindOfClass:[NSArray class]]) {
            rawEnts = (NSArray *)val;
        }
        if (![rawEnts isKindOfClass:[NSArray class]]) return;
        NSMutableArray<NSString *> *clean = [NSMutableArray array];
        for (id e in rawEnts) {
            if ([e isKindOfClass:[NSString class]] && ((NSString *)e).length > 0) {
                [clean addObject:e];
            }
        }
        if (clean.count > 0 && ![clean isEqualToArray:g_rc_entitlements_by_product[key]]) {
            g_rc_entitlements_by_product[key] = [clean copy];
            if (outChanged) *outChanged = YES;
        }
    }];
}

static void learn_rc_product_entitlement_mapping(NSData *data) {
    if (!data || data.length == 0) return;
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) return;
    NSDictionary *map = ((NSDictionary *)obj)[@"product_entitlement_mapping"];
    if (![map isKindOfClass:[NSDictionary class]]) return;
    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    BOOL changed = NO;
    merge_rc_mapping_dict_locked(map, YES, &changed);
    if (changed) {
        save_persisted_state_locked();
    }
    os_unfair_lock_unlock(&g_rcpt_lock);
}

static void read_rc_cached_defaults_locked(void) {
    NSUserDefaults *rcSuite = [[NSUserDefaults alloc] initWithSuiteName:@"com.revenuecat.user_defaults"];
    NSUserDefaults *stdUd = [NSUserDefaults standardUserDefaults];
    NSArray<NSUserDefaults *> *stores = rcSuite ? @[rcSuite, stdUd] : @[stdUd];
    for (NSUserDefaults *ud in stores) {
        id rawMap = [ud objectForKey:@"com.revenuecat.userdefaults.productEntitlementMapping"];
        if ([rawMap isKindOfClass:[NSData class]]) {
            id j = [NSJSONSerialization JSONObjectWithData:(NSData *)rawMap options:0 error:nil];
            if ([j isKindOfClass:[NSDictionary class]]) {
                NSDictionary *byProd = ((NSDictionary *)j)[@"entitlements_by_product"];
                BOOL changed = NO;
                merge_rc_mapping_dict_locked(byProd, NO, &changed);
            }
        }
        if (g_rc_app_user_id.length == 0) {
            NSString *u = [ud stringForKey:@"com.revenuecat.userdefaults.appUserID.new"];
            if (u.length == 0) u = [ud stringForKey:@"com.revenuecat.userdefaults.appUserID"];
            if (u.length > 0) g_rc_app_user_id = [u copy];
        }
    }
}

static NSDictionary *decode_jws_payload_dict(NSString *jws) {
    if (![jws isKindOfClass:[NSString class]] || jws.length == 0) return nil;
    NSArray<NSString *> *parts = [jws componentsSeparatedByString:@"."];
    if (parts.count < 2) return nil;
    NSMutableString *b64 = [parts[1] mutableCopy];
    [b64 replaceOccurrencesOfString:@"-" withString:@"+" options:0 range:NSMakeRange(0, b64.length)];
    [b64 replaceOccurrencesOfString:@"_" withString:@"/" options:0 range:NSMakeRange(0, b64.length)];
    while ((b64.length % 4U) != 0U) {
        [b64 appendString:@"="];
    }
    NSData *payloadData = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
    if (payloadData.length == 0) return nil;
    id obj = [NSJSONSerialization JSONObjectWithData:payloadData options:0 error:nil];
    return [obj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)obj : nil;
}

static NSData *build_rc_customer_info_json(NSURLRequest *req, NSURL *url, NSData *body) {
    (void)req;
    record_rc_user_id_from_url(url);

    NSString *reqPid = nil;
    NSString *reqOrigTx = nil;
    NSString *reqUserId = extract_rc_uid_from_url(url);
    BOOL reqSubHint = NO;
    BOOL reqHasSubHint = NO;

    if (body.length > 0) {
        id j = [NSJSONSerialization JSONObjectWithData:body options:0 error:nil];
        if ([j isKindOfClass:[NSDictionary class]]) {
            NSDictionary *d = (NSDictionary *)j;
            if ([d[@"app_user_id"] isKindOfClass:[NSString class]] && ((NSString *)d[@"app_user_id"]).length > 0) {
                reqUserId = d[@"app_user_id"];
            }
            if ([d[@"product_id"] isKindOfClass:[NSString class]] && ((NSString *)d[@"product_id"]).length > 0) {
                reqPid = d[@"product_id"];
            } else if ([d[@"productId"] isKindOfClass:[NSString class]] && ((NSString *)d[@"productId"]).length > 0) {
                reqPid = d[@"productId"];
            }
            if ([d[@"normal_duration"] isKindOfClass:[NSString class]] ||
                [d[@"trial_duration"] isKindOfClass:[NSString class]]) {
                reqSubHint = YES;
                reqHasSubHint = YES;
            }
            if ([d[@"fetch_token"] isKindOfClass:[NSString class]]) {
                NSDictionary *jws = decode_jws_payload_dict(d[@"fetch_token"]);
                if (jws) {
                    if (reqPid.length == 0 && [jws[@"productId"] isKindOfClass:[NSString class]]) {
                        reqPid = jws[@"productId"];
                    }
                    if ([jws[@"originalTransactionId"] isKindOfClass:[NSString class]]) {
                        reqOrigTx = jws[@"originalTransactionId"];
                    } else if ([jws[@"transactionId"] isKindOfClass:[NSString class]]) {
                        reqOrigTx = jws[@"transactionId"];
                    }
                    if (!reqHasSubHint && [jws[@"type"] isKindOfClass:[NSString class]]) {
                        NSString *tp = [(NSString *)jws[@"type"] lowercaseString];
                        reqSubHint = [tp containsString:@"subscription"];
                        reqHasSubHint = YES;
                    }
                }
            }
        }
    }

    if (reqPid.length > 0) {
        BOOL isSub = reqHasSubHint ? reqSubHint : sn_receipt_is_subscription(reqPid);
        sn_receipt_mark_active_purchase(reqPid, isSub, reqOrigTx);
    }

    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    read_rc_cached_defaults_locked();
    if (reqUserId.length > 0) {
        g_rc_app_user_id = [reqUserId copy];
    }
    NSString *appUserId = g_rc_app_user_id.length > 0
        ? g_rc_app_user_id
        : [NSString stringWithFormat:@"$RCAnonymousID:%@", [[[[NSUUID UUID] UUIDString] lowercaseString] stringByReplacingOccurrencesOfString:@"-" withString:@""]];

    NSMutableArray<NSString *> *prods = [active_or_known_products_locked(nil) mutableCopy];
    if (prods.count == 0 && g_rc_entitlements_by_product.count > 0) {
        NSString *firstMapped = nil;
        for (NSString *k in g_rc_entitlements_by_product) {
            if (g_rc_entitlements_by_product[k].count > 0) {
                firstMapped = k;
                break;
            }
        }
        if (firstMapped) [prods addObject:firstMapped];
    }
    if (prods.count == 0) [prods addObject:@"pro"];

    NSDate *now = [NSDate date];
    NSDate *exp = [now dateByAddingTimeInterval:365.0 * 24.0 * 3600.0];
    NSString *nowIso = rfc3339_from_date(now);
    NSString *expIso = rfc3339_from_date(exp);
    uint64_t nowMs = (uint64_t)([now timeIntervalSince1970] * 1000.0);

    NSMutableDictionary *entitlements = [NSMutableDictionary dictionary];
    NSMutableDictionary *subscriptions = [NSMutableDictionary dictionary];
    NSMutableDictionary *nonSubscriptions = [NSMutableDictionary dictionary];

    for (NSString *pid in prods) {
        NSString *tx = txid_for_product_locked(pid);
        BOOL isSub = is_subscription_locked(pid);
        NSArray<NSString *> *entIds = g_rc_entitlements_by_product[pid];
        BOOL usingFallback = NO;
        if (entIds.count == 0 && g_rc_entitlements_by_product.count == 0) {
            entIds = @[@"full_access", @"pro", @"premium"];
            usingFallback = YES;
        }
        for (NSString *entId in entIds) {
            if (usingFallback && entitlements[entId]) continue;
            NSMutableDictionary *entObj = [@{
                @"grace_period_expires_date": [NSNull null],
                @"product_identifier": pid,
                @"purchase_date": nowIso,
            } mutableCopy];
            entObj[@"expires_date"] = isSub ? expIso : [NSNull null];
            entitlements[entId] = entObj;
        }
        if (isSub) {
            subscriptions[pid] = @{
                @"auto_resume_date": [NSNull null],
                @"billing_issues_detected_at": [NSNull null],
                @"expires_date": expIso,
                @"grace_period_expires_date": [NSNull null],
                @"is_sandbox": @NO,
                @"original_purchase_date": nowIso,
                @"ownership_type": @"PURCHASED",
                @"period_type": @"normal",
                @"purchase_date": nowIso,
                @"refunded_at": [NSNull null],
                @"store": @"app_store",
                @"store_transaction_id": tx,
                @"unsubscribe_detected_at": [NSNull null],
            };
        } else {
            NSString *shortId = tx.length > 10 ? [tx substringToIndex:10] : tx;
            nonSubscriptions[pid] = @[@{
                @"id": shortId,
                @"is_sandbox": @NO,
                @"original_purchase_date": nowIso,
                @"purchase_date": nowIso,
                @"store": @"app_store",
                @"store_transaction_id": tx,
            }];
        }
    }
    os_unfair_lock_unlock(&g_rcpt_lock);

    NSBundle *mb = [NSBundle mainBundle];
    NSString *appVer = [mb objectForInfoDictionaryKey:@"CFBundleVersion"] ?: @"1";
    NSDictionary *resp = @{
        @"request_date": nowIso,
        @"request_date_ms": @(nowMs),
        @"subscriber": @{
            @"entitlements": entitlements,
            @"first_seen": nowIso,
            @"last_seen": nowIso,
            @"management_url": [NSNull null],
            @"non_subscriptions": nonSubscriptions,
            @"original_app_user_id": appUserId,
            @"original_application_version": appVer,
            @"original_purchase_date": nowIso,
            @"other_purchases": @{},
            @"subscriptions": subscriptions,
        },
    };
    return [NSJSONSerialization dataWithJSONObject:resp options:0 error:nil];
}

static BOOL should_intercept_rc_request(NSURLRequest *req, NSURL *url, NSData *explicitBody) {
    if (!url) return NO;
    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    BOOL active = (g_active_purchases && g_active_purchases.count > 0);
    os_unfair_lock_unlock(&g_rcpt_lock);

    if (is_rc_subscriber_url(url)) {
        return active;
    }
    if (!is_rc_receipts_url(url)) {
        return NO;
    }
    if (active) {
        return YES;
    }
    NSData *b = explicitBody ?: req.HTTPBody;
    if (b.length == 0) {
        return NO;
    }
    id j = [NSJSONSerialization JSONObjectWithData:b options:0 error:nil];
    if (![j isKindOfClass:[NSDictionary class]]) {
        return NO;
    }
    NSDictionary *d = (NSDictionary *)j;
    BOOL hasPid = ([d[@"product_id"] isKindOfClass:[NSString class]] && ((NSString *)d[@"product_id"]).length > 0) ||
                  ([d[@"productId"] isKindOfClass:[NSString class]] && ((NSString *)d[@"productId"]).length > 0);
    BOOL hasFetchToken = ([d[@"fetch_token"] isKindOfClass:[NSString class]] && ((NSString *)d[@"fetch_token"]).length > 0);
    BOOL isRestore = ([d[@"is_restore"] respondsToSelector:@selector(boolValue)] && [d[@"is_restore"] boolValue]) ||
                     ([d[@"initiation_source"] isKindOfClass:[NSString class]] &&
                      [[(NSString *)d[@"initiation_source"] lowercaseString] isEqualToString:@"restore"]);
    if (hasPid || hasFetchToken) {
        return YES;
    }
    return !isRestore && ([d[@"receipt_data"] isKindOfClass:[NSString class]] && ((NSString *)d[@"receipt_data"]).length > 0);
}

static NSData *read_request_body(NSURLRequest *req, NSData *explicitBody);

/* ---- Apphud SDK helpers ---- */

static BOOL is_apphud_host(NSString *host) {
    return host && ([host containsString:@"apphud.com"] || [host containsString:@"apphud.io"]);
}

static BOOL is_apphud_subscriptions_url(NSURL *url) {
    if (!url) return NO;
    NSString *h = [[url host] lowercaseString];
    NSString *p = [[url path] lowercaseString];
    return is_apphud_host(h) && [p hasSuffix:@"/subscriptions"];
}

static BOOL is_apphud_customers_url(NSURL *url) {
    if (!url) return NO;
    NSString *h = [[url host] lowercaseString];
    NSString *p = [[url path] lowercaseString];
    return is_apphud_host(h) && [p hasSuffix:@"/customers"];
}

static BOOL is_apphud_learn_url(NSURL *url) {
    if (!url) return NO;
    NSString *h = [[url host] lowercaseString];
    NSString *p = [[url path] lowercaseString];
    return is_apphud_host(h) && ([p hasSuffix:@"/products"] || [p containsString:@"/paywall_configs"]);
}

static NSString *apphud_iso_string(NSDate *date) {
    NSDateFormatter *fmt = [[NSDateFormatter alloc] init];
    fmt.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    fmt.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
    fmt.dateFormat = @"yyyy-MM-dd'T'HH:mm:ss.SSS'Z'";
    return [fmt stringFromDate:date ?: [NSDate date]];
}

static BOOL learn_apphud_groups_from_obj_locked(id obj) {
    BOOL changed = NO;
    if ([obj isKindOfClass:[NSDictionary class]]) {
        NSDictionary *d = (NSDictionary *)obj;
        NSString *gid = [d[@"group_id"] isKindOfClass:[NSString class]] ? d[@"group_id"] : nil;
        NSString *pid = [d[@"product_id"] isKindOfClass:[NSString class]] ? d[@"product_id"] : nil;
        if (pid.length == 0 && [d[@"store"] isKindOfClass:[NSString class]] &&
            [d[@"id"] isKindOfClass:[NSString class]]) {
            pid = d[@"id"];
        }
        if (pid.length > 0 && gid.length > 0) {
            if (!g_apphud_group_by_product) g_apphud_group_by_product = [NSMutableDictionary dictionary];
            if (![g_apphud_group_by_product[pid] isEqualToString:gid]) {
                g_apphud_group_by_product[pid] = [gid copy];
                changed = YES;
            }
        }
        for (id val in [d allValues]) {
            if ([val isKindOfClass:[NSDictionary class]] || [val isKindOfClass:[NSArray class]]) {
                if (learn_apphud_groups_from_obj_locked(val)) changed = YES;
            }
        }
    } else if ([obj isKindOfClass:[NSArray class]]) {
        for (id item in (NSArray *)obj) {
            if ([item isKindOfClass:[NSDictionary class]] || [item isKindOfClass:[NSArray class]]) {
                if (learn_apphud_groups_from_obj_locked(item)) changed = YES;
            }
        }
    }
    return changed;
}

static void learn_apphud_from_response_data(NSData *data) {
    if (data.length == 0) return;
    id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![json isKindOfClass:[NSDictionary class]]) return;
    NSDictionary *root = (NSDictionary *)json;
    id dataNode = root[@"data"];
    NSDictionary *results = nil;
    if ([dataNode isKindOfClass:[NSDictionary class]]) {
        id resNode = ((NSDictionary *)dataNode)[@"results"];
        if ([resNode isKindOfClass:[NSDictionary class]]) {
            results = (NSDictionary *)resNode;
        }
    }

    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    BOOL changed = NO;
    if (results) {
        id uid = results[@"user_id"];
        if ([uid isKindOfClass:[NSString class]] && ((NSString *)uid).length > 0 &&
            ![(NSString *)uid isEqualToString:g_apphud_user_id]) {
            g_apphud_user_id = [(NSString *)uid copy];
            changed = YES;
        }
        id iid = results[@"id"];
        if ([iid isKindOfClass:[NSString class]] && ((NSString *)iid).length > 0 &&
            ![(NSString *)iid isEqualToString:g_apphud_internal_id]) {
            g_apphud_internal_id = [(NSString *)iid copy];
            changed = YES;
        }
        if ([results[@"paywalls"] isKindOfClass:[NSArray class]]) {
            g_apphud_cached_paywalls = [results[@"paywalls"] copy];
        }
        if ([results[@"placements"] isKindOfClass:[NSArray class]]) {
            g_apphud_cached_placements = [results[@"placements"] copy];
        }
        if ([results[@"currency"] isKindOfClass:[NSDictionary class]]) {
            g_apphud_cached_currency = [results[@"currency"] copy];
        }
    }
    if (learn_apphud_groups_from_obj_locked(root)) {
        changed = YES;
    }
    if (changed) {
        save_persisted_state_locked();
    }
    os_unfair_lock_unlock(&g_rcpt_lock);
    if (changed) {
        sn_logf("APPHUD", "Updated learned Apphud metadata");
    }
}

static void extract_apphud_request_info(NSURLRequest *req,
                                        NSData *body,
                                        BOOL markActive,
                                        NSString **outPid,
                                        NSString **outTxId,
                                        BOOL *outIsSub) {
    if (outPid) *outPid = nil;
    if (outTxId) *outTxId = nil;
    if (outIsSub) *outIsSub = NO;

    NSData *b = read_request_body(req, body);
    if (b.length == 0) return;
    id json = [NSJSONSerialization JSONObjectWithData:b options:0 error:nil];
    if (![json isKindOfClass:[NSDictionary class]]) return;
    NSDictionary *d = (NSDictionary *)json;

    NSString *reqUid = nil;
    if ([d[@"user_id"] isKindOfClass:[NSString class]] && ((NSString *)d[@"user_id"]).length > 0) {
        reqUid = d[@"user_id"];
    } else if ([d[@"customer_id"] isKindOfClass:[NSString class]] && ((NSString *)d[@"customer_id"]).length > 0) {
        reqUid = d[@"customer_id"];
    }

    NSDictionary *txDict = [d[@"transaction"] isKindOfClass:[NSDictionary class]] ? d[@"transaction"] : nil;
    NSDictionary *pinfoDict = [d[@"product_info"] isKindOfClass:[NSDictionary class]] ? d[@"product_info"] : nil;

    NSString *pid = nil;
    if ([d[@"product_id"] isKindOfClass:[NSString class]] && ((NSString *)d[@"product_id"]).length > 0) {
        pid = d[@"product_id"];
    } else if ([txDict[@"product_id"] isKindOfClass:[NSString class]] && ((NSString *)txDict[@"product_id"]).length > 0) {
        pid = txDict[@"product_id"];
    } else if ([pinfoDict[@"product_id"] isKindOfClass:[NSString class]] && ((NSString *)pinfoDict[@"product_id"]).length > 0) {
        pid = pinfoDict[@"product_id"];
    }

    NSString *txId = nil;
    if ([d[@"original_transaction_id"] isKindOfClass:[NSString class]] && ((NSString *)d[@"original_transaction_id"]).length > 0) {
        txId = d[@"original_transaction_id"];
    } else if ([d[@"transaction_id"] isKindOfClass:[NSString class]] && ((NSString *)d[@"transaction_id"]).length > 0) {
        txId = d[@"transaction_id"];
    } else if ([txDict[@"original_transaction_id"] isKindOfClass:[NSString class]] && ((NSString *)txDict[@"original_transaction_id"]).length > 0) {
        txId = txDict[@"original_transaction_id"];
    } else if ([txDict[@"transaction_id"] isKindOfClass:[NSString class]] && ((NSString *)txDict[@"transaction_id"]).length > 0) {
        txId = txDict[@"transaction_id"];
    }

    BOOL hasSubHint = NO;
    BOOL explicitNonSub = NO;
    if (pinfoDict) {
        if ([pinfoDict[@"period"] isKindOfClass:[NSDictionary class]] ||
            [pinfoDict[@"subscription_period"] isKindOfClass:[NSDictionary class]] ||
            ([pinfoDict[@"unit"] isKindOfClass:[NSString class]] && ((NSString *)pinfoDict[@"unit"]).length > 0)) {
            hasSubHint = YES;
        }
        id typeVal = pinfoDict[@"type"];
        if ([typeVal isKindOfClass:[NSString class]]) {
            NSString *tl = [(NSString *)typeVal lowercaseString];
            if ([tl containsString:@"auto"] || [tl containsString:@"sub"]) {
                hasSubHint = YES;
            } else if ([tl containsString:@"consum"] || [tl containsString:@"non"]) {
                explicitNonSub = YES;
            }
        }
    }

    if (reqUid.length > 0) {
        os_unfair_lock_lock(&g_rcpt_lock);
        ensure_persisted_loaded_locked();
        if (![reqUid isEqualToString:g_apphud_user_id]) {
            g_apphud_user_id = [reqUid copy];
            save_persisted_state_locked();
        }
        os_unfair_lock_unlock(&g_rcpt_lock);
    }

    BOOL isSub = NO;
    if (pid.length > 0) {
        os_unfair_lock_lock(&g_rcpt_lock);
        ensure_persisted_loaded_locked();
        if (g_product_subs && g_product_subs[pid]) {
            isSub = [g_product_subs[pid] boolValue];
        } else if (explicitNonSub) {
            isSub = NO;
        } else if (hasSubHint) {
            isSub = YES;
        } else {
            isSub = is_subscription_locked(pid);
        }
        os_unfair_lock_unlock(&g_rcpt_lock);

        if (markActive) {
            sn_receipt_mark_active_purchase(pid, isSub, txId);
        }
    }

    if (outPid) *outPid = pid;
    if (outTxId) *outTxId = txId;
    if (outIsSub) *outIsSub = isSub;
}

static NSArray<NSDictionary *> *build_apphud_items_locked(NSArray<NSString *> *pids) {
    NSDate *now = [NSDate date];
    NSDate *started = [now dateByAddingTimeInterval:-60.0];
    NSDate *exp = [now dateByAddingTimeInterval:365.0 * 24.0 * 3600.0];
    NSString *startedIso = apphud_iso_string(started);
    NSString *expIso = apphud_iso_string(exp);

    NSMutableArray<NSDictionary *> *items = [NSMutableArray array];
    for (NSString *pid in pids) {
        if (![pid isKindOfClass:[NSString class]] || pid.length == 0) continue;
        NSString *tx = txid_for_product_locked(pid);
        BOOL isSub = is_subscription_locked(pid);
        if (isSub) {
            NSString *gid = g_apphud_group_by_product[pid] ?: @"";
            [items addObject:@{
                @"id": [NSString stringWithFormat:@"vsp_sub_%@", tx],
                @"kind": @"autorenewable",
                @"product_id": pid,
                @"expires_at": expIso,
                @"started_at": startedIso,
                @"cancelled_at": [NSNull null],
                @"in_retry_billing": @NO,
                @"autorenew_enabled": @YES,
                @"introductory_activated": @NO,
                @"environment": @"production",
                @"local": @NO,
                @"group_id": gid,
                @"status": @"regular",
                @"original_transaction_id": tx,
                @"autorenew_product_id": pid,
            }];
        } else {
            [items addObject:@{
                @"kind": @"nonrenewable",
                @"product_id": pid,
                @"started_at": startedIso,
                @"cancelled_at": [NSNull null],
                @"environment": @"production",
                @"local": @NO,
                @"transaction_id": tx,
                @"is_consumable": @NO,
            }];
        }
    }
    return items;
}

static NSData *build_apphud_user_json(NSURLRequest *req, NSURL *url, NSData *body) {
    BOOL markActive = is_apphud_subscriptions_url(url);
    NSString *reqPid = nil;
    NSString *reqTxId = nil;
    BOOL reqIsSub = NO;
    extract_apphud_request_info(req, body, markActive, &reqPid, &reqTxId, &reqIsSub);

    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    if (reqPid.length > 0 && reqTxId.length > 0) {
        if (!g_product_txids) g_product_txids = [NSMutableDictionary dictionary];
        g_product_txids[reqPid] = [reqTxId copy];
    }
    NSArray<NSString *> *pids = active_or_known_products_locked(reqPid);
    if (pids.count == 0) {
        pids = reqPid.length > 0 ? @[reqPid] : @[];
    }
    NSArray<NSDictionary *> *items = build_apphud_items_locked(pids);
    NSString *userId = g_apphud_user_id.length > 0
        ? [g_apphud_user_id copy]
        : [[[NSUUID UUID] UUIDString] lowercaseString];
    NSString *internalId = g_apphud_internal_id.length > 0 ? [g_apphud_internal_id copy] : userId;
    if (g_apphud_user_id.length == 0) {
        g_apphud_user_id = [userId copy];
    }
    NSMutableDictionary *results = [@{
        @"id": internalId,
        @"user_id": userId,
        @"swizzle_disabled": @NO,
        @"total_devices_count": @1,
        @"subscriptions": items ?: @[],
    } mutableCopy];
    if (g_apphud_cached_paywalls) results[@"paywalls"] = g_apphud_cached_paywalls;
    if (g_apphud_cached_placements) results[@"placements"] = g_apphud_cached_placements;
    if (g_apphud_cached_currency) results[@"currency"] = g_apphud_cached_currency;
    os_unfair_lock_unlock(&g_rcpt_lock);

    NSDictionary *envelope = @{
        @"data": @{
            @"results": results,
        },
        @"errors": [NSNull null],
    };
    return [NSJSONSerialization dataWithJSONObject:envelope options:0 error:nil];
}

static NSData *patch_apphud_customers_response(NSData *origData,
                                               NSURLRequest *req,
                                               NSURL *url,
                                               NSData *body) {
    learn_apphud_from_response_data(origData);
    extract_apphud_request_info(req, body, NO, NULL, NULL, NULL);

    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    BOOL active = (g_active_purchases && g_active_purchases.count > 0);
    NSArray<NSString *> *activePids = active ? [g_active_purchases array] : @[];
    os_unfair_lock_unlock(&g_rcpt_lock);

    if (!active) {
        return origData;
    }
    if (origData.length == 0) {
        return build_apphud_user_json(req, url, body);
    }

    id parsed = [NSJSONSerialization JSONObjectWithData:origData
                                                options:NSJSONReadingMutableContainers
                                                  error:nil];
    if (![parsed isKindOfClass:[NSMutableDictionary class]]) {
        return build_apphud_user_json(req, url, body);
    }
    NSMutableDictionary *root = (NSMutableDictionary *)parsed;
    NSMutableDictionary *dataDict = [root[@"data"] isKindOfClass:[NSMutableDictionary class]] ? root[@"data"] : nil;
    if (!dataDict) {
        return build_apphud_user_json(req, url, body);
    }
    NSMutableDictionary *results = [dataDict[@"results"] isKindOfClass:[NSMutableDictionary class]] ? dataDict[@"results"] : nil;
    if (!results) {
        return build_apphud_user_json(req, url, body);
    }

    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    NSArray<NSDictionary *> *synthItems = build_apphud_items_locked(activePids);
    os_unfair_lock_unlock(&g_rcpt_lock);

    NSMutableSet<NSString *> *activeSet = [NSMutableSet setWithArray:activePids];
    NSMutableArray *merged = [NSMutableArray array];
    id existingSubs = results[@"subscriptions"];
    if ([existingSubs isKindOfClass:[NSArray class]]) {
        for (id entry in (NSArray *)existingSubs) {
            if ([entry isKindOfClass:[NSDictionary class]]) {
                NSString *ep = ((NSDictionary *)entry)[@"product_id"];
                if ([ep isKindOfClass:[NSString class]] && [activeSet containsObject:ep]) {
                    continue;
                }
            }
            [merged addObject:entry];
        }
    }
    [merged addObjectsFromArray:synthItems];
    results[@"subscriptions"] = merged;
    [results removeObjectForKey:@"autorenewables"];
    [results removeObjectForKey:@"nonrenewables"];
    results[@"swizzle_disabled"] = @NO;

    NSData *out = [NSJSONSerialization dataWithJSONObject:root options:0 error:nil];
    return out.length > 0 ? out : build_apphud_user_json(req, url, body);
}

/* ---- Qonversion SDK helpers ---- */

static BOOL is_qonv_host(NSString *host) {
    return host && [host containsString:@"qonversion.io"] && ![host containsString:@"sdk-logs."];
}

static BOOL is_qonv_init_url(NSURL *url) {
    if (!url) return NO;
    NSString *h = [[url host] lowercaseString];
    NSString *p = [[url path] lowercaseString];
    return is_qonv_host(h) && [p hasSuffix:@"/v1/user/init"];
}

static BOOL is_qonv_purchase_url(NSURL *url) {
    if (!url) return NO;
    NSString *h = [[url host] lowercaseString];
    NSString *p = [[url path] lowercaseString];
    return is_qonv_host(h) && [p hasSuffix:@"/v1/user/purchase"];
}

static BOOL qonv_request_is_restore_like(NSURLRequest *req) {
    if (!req) return NO;
    NSString *trig = [[req valueForHTTPHeaderField:@"Trigger"] lowercaseString];
    if (trig.length == 0) return NO;
    return [trig isEqualToString:@"restore"] ||
           [trig isEqualToString:@"synchistoricaldata"] ||
           [trig isEqualToString:@"handlestorekit2transactions"];
}

static void learn_qonv_from_response_data(NSData *data) {
    if (data.length == 0) return;
    id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![json isKindOfClass:[NSDictionary class]]) return;
    NSDictionary *root = (NSDictionary *)json;
    NSDictionary *d = [root[@"data"] isKindOfClass:[NSDictionary class]] ? root[@"data"] : nil;
    if (!d) return;

    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    if (!g_qonv_store_to_qid) g_qonv_store_to_qid = [NSMutableDictionary dictionary];
    if (!g_qonv_qid_to_entitlements) g_qonv_qid_to_entitlements = [NSMutableDictionary dictionary];
    if (!g_product_subs) g_product_subs = [NSMutableDictionary dictionary];

    BOOL changed = NO;
    id uid = d[@"uid"];
    if ([uid isKindOfClass:[NSString class]] && ((NSString *)uid).length > 0 &&
        ![(NSString *)uid isEqualToString:g_qonv_uid]) {
        g_qonv_uid = [(NSString *)uid copy];
        changed = YES;
    }

    NSArray<NSString *> *prodKeys = @[@"products", @"user_products"];
    for (NSString *pk in prodKeys) {
        id arr = d[pk];
        if (![arr isKindOfClass:[NSArray class]]) continue;
        if ([pk isEqualToString:@"products"]) g_qonv_cached_products = [arr copy];
        if ([pk isEqualToString:@"user_products"]) g_qonv_cached_user_products = [arr copy];
        for (id item in (NSArray *)arr) {
            if (![item isKindOfClass:[NSDictionary class]]) continue;
            NSDictionary *pd = (NSDictionary *)item;
            NSString *qid = [pd[@"id"] isKindOfClass:[NSString class]] ? pd[@"id"] : nil;
            NSString *sid = [pd[@"store_id"] isKindOfClass:[NSString class]] ? pd[@"store_id"] : nil;
            if (qid.length > 0 && sid.length > 0) {
                if (![g_qonv_store_to_qid[sid] isEqualToString:qid]) {
                    g_qonv_store_to_qid[sid] = [qid copy];
                    changed = YES;
                }
                id tVal = pd[@"type"];
                if ([tVal respondsToSelector:@selector(intValue)] && !g_product_subs[sid]) {
                    g_product_subs[sid] = @([tVal intValue] != 2);
                    changed = YES;
                }
            }
        }
    }

    if ([d[@"offerings"] isKindOfClass:[NSArray class]]) {
        g_qonv_cached_offerings = [d[@"offerings"] copy];
    }

    id pp = d[@"products_permissions"];
    if ([pp isKindOfClass:[NSDictionary class]]) {
        g_qonv_cached_products_permissions = [pp copy];
        __block BOOL ppChanged = NO;
        [(NSDictionary *)pp enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
            (void)stop;
            if (![k isKindOfClass:[NSString class]] || ((NSString *)k).length == 0) return;
            if (![v isKindOfClass:[NSArray class]]) return;
            NSMutableArray<NSString *> *clean = [NSMutableArray array];
            for (id e in (NSArray *)v) {
                if ([e isKindOfClass:[NSString class]] && ((NSString *)e).length > 0) [clean addObject:e];
            }
            if (clean.count > 0 && ![g_qonv_qid_to_entitlements[k] isEqualToArray:clean]) {
                g_qonv_qid_to_entitlements[k] = [clean copy];
                ppChanged = YES;
            }
        }];
        if (ppChanged) changed = YES;
    }

    if (changed) {
        save_persisted_state_locked();
    }
    os_unfair_lock_unlock(&g_rcpt_lock);
    if (changed) {
        sn_logf("QONV", "Updated learned Qonversion metadata");
    }
}

static void extract_qonv_request_info(NSURLRequest *req,
                                      NSData *body,
                                      BOOL markActive,
                                      NSString **outPid,
                                      NSString **outTxId,
                                      BOOL *outIsSub) {
    if (outPid) *outPid = nil;
    if (outTxId) *outTxId = nil;
    if (outIsSub) *outIsSub = NO;

    NSData *b = read_request_body(req, body);
    if (b.length == 0) return;
    id json = [NSJSONSerialization JSONObjectWithData:b options:0 error:nil];
    if (![json isKindOfClass:[NSDictionary class]]) return;
    NSDictionary *d = (NSDictionary *)json;

    NSString *reqUid = [d[@"uid"] isKindOfClass:[NSString class]] ? d[@"uid"] : nil;
    if (reqUid.length > 0) {
        os_unfair_lock_lock(&g_rcpt_lock);
        ensure_persisted_loaded_locked();
        if (![reqUid isEqualToString:g_qonv_uid]) {
            g_qonv_uid = [reqUid copy];
            save_persisted_state_locked();
        }
        os_unfair_lock_unlock(&g_rcpt_lock);
    }

    NSDictionary *purch = [d[@"purchase"] isKindOfClass:[NSDictionary class]] ? d[@"purchase"] : nil;
    NSString *pid = nil;
    NSString *txId = nil;
    BOOL hasPeriod = NO;
    if (purch) {
        if ([purch[@"product"] isKindOfClass:[NSString class]] && ((NSString *)purch[@"product"]).length > 0) {
            pid = purch[@"product"];
        }
        if ([purch[@"original_transaction_id"] isKindOfClass:[NSString class]] &&
            ((NSString *)purch[@"original_transaction_id"]).length > 0) {
            txId = purch[@"original_transaction_id"];
        } else if ([purch[@"transaction_id"] isKindOfClass:[NSString class]] &&
                   ((NSString *)purch[@"transaction_id"]).length > 0) {
            txId = purch[@"transaction_id"];
        }
        id pu = purch[@"period_unit"];
        if ([pu isKindOfClass:[NSString class]] && ((NSString *)pu).length > 0) {
            hasPeriod = YES;
        } else if ([pu isKindOfClass:[NSNumber class]]) {
            hasPeriod = YES;
        }
    }

    BOOL isSub = NO;
    if (pid.length > 0) {
        os_unfair_lock_lock(&g_rcpt_lock);
        ensure_persisted_loaded_locked();
        if (g_product_subs && g_product_subs[pid]) {
            isSub = [g_product_subs[pid] boolValue];
        } else if (hasPeriod) {
            isSub = YES;
        } else {
            isSub = is_subscription_locked(pid);
        }
        os_unfair_lock_unlock(&g_rcpt_lock);

        if (markActive) {
            sn_receipt_mark_active_purchase(pid, isSub, txId);
        }
    }

    if (outPid) *outPid = pid;
    if (outTxId) *outTxId = txId;
    if (outIsSub) *outIsSub = isSub;
}

static NSArray<NSDictionary *> *build_qonv_permissions_locked(NSArray<NSString *> *pids) {
    long long nowSec = (long long)[[NSDate date] timeIntervalSince1970];
    long long startSec = nowSec - 60LL;
    long long expSec = nowSec + 365LL * 86400LL;

    NSMutableArray<NSDictionary *> *perms = [NSMutableArray array];
    NSMutableSet<NSString *> *seenEnts = [NSMutableSet set];
    for (NSString *storeId in pids) {
        if (![storeId isKindOfClass:[NSString class]] || storeId.length == 0) continue;
        NSString *qid = g_qonv_store_to_qid[storeId] ?: storeId;
        NSArray<NSString *> *entIds = g_qonv_qid_to_entitlements[qid] ?: g_qonv_qid_to_entitlements[storeId];
        BOOL usingFallback = NO;
        if (entIds.count == 0 && g_qonv_qid_to_entitlements.count == 0) {
            entIds = @[@"premium", @"pro", @"plus", @"full_access"];
            usingFallback = YES;
        }
        if (entIds.count == 0) continue;

        BOOL isSub = is_subscription_locked(storeId);
        NSString *tx = txid_for_product_locked(storeId);
        NSMutableDictionary *txObj = [@{
            @"environment": @"production",
            @"ownership_type": @"owner",
            @"type": isSub ? @"subscription_started" : @"nonconsumable_purchase",
            @"transaction_id": tx,
            @"original_transaction_id": tx,
            @"transaction_timestamp": @(startSec),
        } mutableCopy];
        if (isSub) {
            txObj[@"expiration_timestamp"] = @(expSec);
        }

        for (NSString *entId in entIds) {
            if (usingFallback && [seenEnts containsObject:entId]) continue;
            [seenEnts addObject:entId];
            NSMutableDictionary *perm = [@{
                @"id": entId,
                @"associated_product": qid,
                @"active": @1,
                @"renew_state": isSub ? @1 : @(-1),
                @"source": @"appstore",
                @"grant_type": @"purchase",
                @"current_period_type": @"regular",
                @"started_timestamp": @(startSec),
                @"first_purchase_timestamp": @(startSec),
                @"last_purchase_timestamp": @(startSec),
                @"renews_count": @0,
                @"store_transactions": @[txObj],
            } mutableCopy];
            if (isSub) {
                perm[@"expiration_timestamp"] = @(expSec);
            }
            [perms addObject:perm];
        }
    }
    return perms;
}

static NSData *build_qonv_response_json(NSURLRequest *req, NSURL *url, NSData *body) {
    BOOL markActive = is_qonv_purchase_url(url);
    NSString *reqPid = nil;
    NSString *reqTxId = nil;
    BOOL reqIsSub = NO;
    extract_qonv_request_info(req, body, markActive, &reqPid, &reqTxId, &reqIsSub);

    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    if (reqPid.length > 0 && reqTxId.length > 0) {
        if (!g_product_txids) g_product_txids = [NSMutableDictionary dictionary];
        g_product_txids[reqPid] = [reqTxId copy];
    }
    NSArray<NSString *> *pids = active_or_known_products_locked(reqPid);
    if (pids.count == 0) {
        pids = reqPid.length > 0 ? @[reqPid] : @[];
    }
    NSArray<NSDictionary *> *perms = build_qonv_permissions_locked(pids);
    NSString *uid = g_qonv_uid.length > 0
        ? [g_qonv_uid copy]
        : [NSString stringWithFormat:@"QON_%@", [[[NSUUID UUID] UUIDString] lowercaseString]];
    if (g_qonv_uid.length == 0) {
        g_qonv_uid = [uid copy];
    }
    long long nowSec = (long long)[[NSDate date] timeIntervalSince1970];
    NSMutableDictionary *data = [@{
        @"timestamp": @(nowSec),
        @"uid": uid,
        @"permissions": perms ?: @[],
        @"products": g_qonv_cached_products ?: @[],
        @"user_products": g_qonv_cached_user_products ?: @[],
    } mutableCopy];
    if (g_qonv_cached_offerings) data[@"offerings"] = g_qonv_cached_offerings;
    if (g_qonv_cached_products_permissions) data[@"products_permissions"] = g_qonv_cached_products_permissions;
    os_unfair_lock_unlock(&g_rcpt_lock);

    NSDictionary *envelope = @{
        @"success": @YES,
        @"data": data,
    };
    return [NSJSONSerialization dataWithJSONObject:envelope options:0 error:nil];
}

static NSData *patch_qonv_init_response(NSData *origData,
                                        NSURLRequest *req,
                                        NSURL *url,
                                        NSData *body) {
    learn_qonv_from_response_data(origData);
    extract_qonv_request_info(req, body, NO, NULL, NULL, NULL);

    BOOL restoreLike = qonv_request_is_restore_like(req);
    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    BOOL hasActive = (g_active_purchases && g_active_purchases.count > 0);
    NSArray<NSString *> *pids = hasActive
        ? [g_active_purchases array]
        : (restoreLike ? active_or_known_products_locked(nil) : @[]);
    os_unfair_lock_unlock(&g_rcpt_lock);

    if (pids.count == 0) {
        return origData;
    }
    if (origData.length == 0) {
        return build_qonv_response_json(req, url, body);
    }

    id parsed = [NSJSONSerialization JSONObjectWithData:origData
                                                options:NSJSONReadingMutableContainers
                                                  error:nil];
    if (![parsed isKindOfClass:[NSMutableDictionary class]]) {
        return build_qonv_response_json(req, url, body);
    }
    NSMutableDictionary *root = (NSMutableDictionary *)parsed;
    NSMutableDictionary *data = [root[@"data"] isKindOfClass:[NSMutableDictionary class]] ? root[@"data"] : nil;
    if (!data) {
        return build_qonv_response_json(req, url, body);
    }

    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    NSArray<NSDictionary *> *synthPerms = build_qonv_permissions_locked(pids);
    os_unfair_lock_unlock(&g_rcpt_lock);

    NSMutableSet<NSString *> *synthIds = [NSMutableSet set];
    for (NSDictionary *p in synthPerms) {
        NSString *eid = p[@"id"];
        if ([eid isKindOfClass:[NSString class]]) [synthIds addObject:eid];
    }
    NSMutableArray *merged = [NSMutableArray array];
    id existingPerms = data[@"permissions"];
    if ([existingPerms isKindOfClass:[NSArray class]]) {
        for (id entry in (NSArray *)existingPerms) {
            if ([entry isKindOfClass:[NSDictionary class]]) {
                NSString *eid = ((NSDictionary *)entry)[@"id"];
                if ([eid isKindOfClass:[NSString class]] && [synthIds containsObject:eid]) {
                    continue;
                }
            }
            [merged addObject:entry];
        }
    }
    [merged addObjectsFromArray:synthPerms];
    data[@"permissions"] = merged;
    root[@"success"] = @YES;

    NSData *out = [NSJSONSerialization dataWithJSONObject:root options:0 error:nil];
    return out.length > 0 ? out : build_qonv_response_json(req, url, body);
}

static BOOL is_passthrough_patch_url(NSURL *url) {
    if (!url) return NO;
    return is_apphud_customers_url(url) || is_apphud_learn_url(url) || is_qonv_init_url(url);
}

static BOOL should_intercept_adapty_url(NSURL *url) {
    if (!url) return NO;
    if (is_adapty_validate_url(url)) return YES;
    if (is_adapty_profile_url(url)) {
        os_unfair_lock_lock(&g_rcpt_lock);
        ensure_persisted_loaded_locked();
        BOOL active = (g_active_purchases && g_active_purchases.count > 0);
        os_unfair_lock_unlock(&g_rcpt_lock);
        return active;
    }
    return NO;
}

static NSData *read_request_body(NSURLRequest *req, NSData *explicitBody) {
    if (explicitBody.length > 0) return explicitBody;
    if (!req) return nil;
    if (req.HTTPBody.length > 0) return req.HTTPBody;
    NSInputStream *stream = req.HTTPBodyStream;
    if (!stream) return nil;
    BOOL openedHere = NO;
    if (stream.streamStatus == NSStreamStatusNotOpen) {
        [stream open];
        openedHere = YES;
    }
    NSMutableData *acc = [NSMutableData data];
    uint8_t buf[4096];
    while (acc.length < 1048576U) {
        NSInteger n = [stream read:buf maxLength:sizeof(buf)];
        if (n <= 0) break;
        [acc appendBytes:buf length:(NSUInteger)n];
    }
    if (openedHere) {
        [stream close];
    }
    return acc.length > 0 ? acc : nil;
}

static void vsp_echo_idempotency_if_needed(NSURLRequest *origReq, NSURL *origUrl, NSMutableDictionary *hdrs) {
    if (!origReq || !origUrl || !hdrs) return;
    if (!is_apphud_host([[origUrl host] lowercaseString])) return;
    NSString *idem = [origReq valueForHTTPHeaderField:@"Idempotency-Key"];
    if (idem.length > 0) {
        hdrs[@"Idempotency-Key"] = idem;
    }
}

static NSHTTPURLResponse *vsp_rebuilt_http_response(NSHTTPURLResponse *origResp,
                                                    NSURL *fallbackUrl,
                                                    NSURLRequest *origReq,
                                                    NSData *newBody) {
    NSMutableDictionary *hdrs = [NSMutableDictionary dictionary];
    if ([origResp isKindOfClass:[NSHTTPURLResponse class]] && origResp.allHeaderFields) {
        [origResp.allHeaderFields enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
            (void)stop;
            if (![k isKindOfClass:[NSString class]]) return;
            NSString *kl = [(NSString *)k lowercaseString];
            if ([kl isEqualToString:@"content-encoding"] ||
                [kl isEqualToString:@"transfer-encoding"] ||
                [kl isEqualToString:@"content-length"]) {
                return;
            }
            hdrs[k] = v;
        }];
    }
    if (!hdrs[@"Content-Type"] && !hdrs[@"content-type"]) {
        hdrs[@"Content-Type"] = @"application/json; charset=utf-8";
    }
    hdrs[@"Content-Length"] = [NSString stringWithFormat:@"%lu", (unsigned long)newBody.length];
    vsp_echo_idempotency_if_needed(origReq, origResp.URL ?: fallbackUrl, hdrs);
    return [[NSHTTPURLResponse alloc] initWithURL:origResp.URL ?: fallbackUrl
                                       statusCode:origResp ? origResp.statusCode : 200
                                      HTTPVersion:@"HTTP/1.1"
                                     headerFields:hdrs];
}

static NSData *build_intercepted_response(NSURLRequest *origReq,
                                          NSURL *origUrl,
                                          NSData *body,
                                          NSHTTPURLResponse **outResp) {
    NSData *json = nil;
    NSMutableDictionary *hdrs = [@{@"Content-Type": @"application/json"} mutableCopy];
    if (is_adapty_validate_url(origUrl) || is_adapty_profile_url(origUrl)) {
        json = build_adapty_profile_json(origReq, origUrl, body);
        hdrs[@"x-response-hash"] = [NSString stringWithFormat:@"vsp-%llu",
                                    (unsigned long long)([[NSDate date] timeIntervalSince1970] * 1000.0)];
        sn_logf("ADAPTY", "Serving synthetic AdaptyProfile (%lu bytes) for %s",
                (unsigned long)json.length, [origUrl.absoluteString UTF8String]);
        if (sn_config_get()->debug_log && json.length > 0) {
            const char *jb = (const char *)json.bytes;
            size_t rem = json.length;
            size_t off = 0;
            for (int chunk = 0; rem > 0 && chunk < 8; chunk++) {
                size_t take = rem > 380U ? 380U : rem;
                sn_logf("ADAPTY", "json[%d]=%.*s", chunk, (int)take, jb + off);
                off += take;
                rem -= take;
            }
        }
    } else if (is_rc_receipts_url(origUrl) || is_rc_subscriber_url(origUrl)) {
        json = build_rc_customer_info_json(origReq, origUrl, body);
        hdrs[@"Content-Type"] = @"application/json; charset=utf-8";
        hdrs[@"X-RevenueCat-Request-Time"] = [NSString stringWithFormat:@"%llu",
                                              (unsigned long long)([[NSDate date] timeIntervalSince1970] * 1000.0)];
        sn_logf("RC", "Serving synthetic CustomerInfo (%lu bytes) for %s",
                (unsigned long)json.length, [origUrl.absoluteString UTF8String]);
        if (sn_config_get()->debug_log && json.length > 0) {
            const char *jb = (const char *)json.bytes;
            size_t rem = json.length;
            size_t off = 0;
            for (int chunk = 0; rem > 0 && chunk < 8; chunk++) {
                size_t take = rem > 380U ? 380U : rem;
                sn_logf("RC", "json[%d]=%.*s", chunk, (int)take, jb + off);
                off += take;
                rem -= take;
            }
        }
    } else if (is_apphud_subscriptions_url(origUrl) || is_apphud_customers_url(origUrl)) {
        json = build_apphud_user_json(origReq, origUrl, body);
        hdrs[@"Content-Type"] = @"application/json; charset=utf-8";
        vsp_echo_idempotency_if_needed(origReq, origUrl, hdrs);
        sn_logf("APPHUD", "Serving synthetic ApphudUser (%lu bytes) for %s",
                (unsigned long)json.length, [origUrl.absoluteString UTF8String]);
    } else if (is_qonv_purchase_url(origUrl) || is_qonv_init_url(origUrl)) {
        json = build_qonv_response_json(origReq, origUrl, body);
        hdrs[@"Content-Type"] = @"application/json; charset=utf-8";
        sn_logf("QONV", "Serving synthetic Qonversion response (%lu bytes) for %s",
                (unsigned long)json.length, [origUrl.absoluteString UTF8String]);
    } else {
        json = sn_receipt_build_verify_json(body);
        sn_logf("VERIFY", "Serving synthetic verifyReceipt (%lu bytes) for %s",
                (unsigned long)json.length, [origUrl.absoluteString UTF8String]);
    }
    if (!json) json = [NSData data];
    hdrs[@"Content-Length"] = [NSString stringWithFormat:@"%lu", (unsigned long)json.length];
    if (outResp) {
        *outResp = [[NSHTTPURLResponse alloc] initWithURL:origUrl ?: [NSURL URLWithString:@"https://buy.itunes.apple.com/verifyReceipt"]
                                               statusCode:200
                                              HTTPVersion:@"HTTP/1.1"
                                             headerFields:hdrs];
    }
    return json;
}

static void handle_passthrough_completion(NSURLRequest *req,
                                          NSURL *url,
                                          NSData *reqBody,
                                          NSData *data,
                                          NSURLResponse *resp,
                                          NSError *err,
                                          NSData **outData,
                                          NSURLResponse **outResp,
                                          NSError **outErr) {
    NSData *resData = data;
    NSURLResponse *resResp = resp;
    NSError *resErr = err;

    NSHTTPURLResponse *httpResp = [resp isKindOfClass:[NSHTTPURLResponse class]] ? (NSHTTPURLResponse *)resp : nil;
    BOOL ok2xx = (!err && httpResp && httpResp.statusCode >= 200 && httpResp.statusCode < 300);

    if (is_apphud_learn_url(url)) {
        if (ok2xx && data.length > 0) {
            learn_apphud_from_response_data(data);
        }
    } else if (is_apphud_customers_url(url)) {
        if (ok2xx) {
            NSData *patched = patch_apphud_customers_response(data, req, url, reqBody);
            if (patched && patched != data) {
                resData = patched;
                resResp = vsp_rebuilt_http_response(httpResp, url, req, patched);
                sn_logf("APPHUD", "Patched /customers response (%lu bytes)", (unsigned long)patched.length);
            }
        } else {
            os_unfair_lock_lock(&g_rcpt_lock);
            ensure_persisted_loaded_locked();
            BOOL active = (g_active_purchases && g_active_purchases.count > 0);
            os_unfair_lock_unlock(&g_rcpt_lock);
            if (active) {
                NSHTTPURLResponse *synthResp = nil;
                resData = build_intercepted_response(req, url, reqBody, &synthResp);
                resResp = synthResp;
                resErr = nil;
            }
        }
    } else if (is_qonv_init_url(url)) {
        if (ok2xx) {
            NSData *patched = patch_qonv_init_response(data, req, url, reqBody);
            if (patched && patched != data) {
                resData = patched;
                resResp = vsp_rebuilt_http_response(httpResp, url, req, patched);
                sn_logf("QONV", "Patched /v1/user/init response (%lu bytes)", (unsigned long)patched.length);
            }
        } else {
            BOOL restoreLike = qonv_request_is_restore_like(req);
            os_unfair_lock_lock(&g_rcpt_lock);
            ensure_persisted_loaded_locked();
            BOOL active = (g_active_purchases && g_active_purchases.count > 0) ||
                          (restoreLike && active_or_known_products_locked(nil).count > 0);
            os_unfair_lock_unlock(&g_rcpt_lock);
            if (active) {
                NSHTTPURLResponse *synthResp = nil;
                resData = build_intercepted_response(req, url, reqBody, &synthResp);
                resResp = synthResp;
                resErr = nil;
            }
        }
    }

    if (outData) *outData = resData;
    if (outResp) *outResp = resResp;
    if (outErr) *outErr = resErr;
}

static void fake_task_resume(id self, SEL _cmd) {
    (void)_cmd;
    void (^cb)(NSData *, NSURLResponse *, NSError *) = objc_getAssociatedObject(self, &kSnVerifyHandlerKey);
    if (!cb) return;
    objc_setAssociatedObject(self, &kSnVerifyHandlerKey, nil, OBJC_ASSOCIATION_ASSIGN);
    objc_setAssociatedObject(self, &kSnVerifyStateKey, @(NSURLSessionTaskStateRunning), OBJC_ASSOCIATION_RETAIN_NONATOMIC);

    NSData *body = objc_getAssociatedObject(self, &kSnVerifyBodyKey);
    NSURL *origUrl = objc_getAssociatedObject(self, &kSnVerifyUrlKey);
    NSURLRequest *origReq = objc_getAssociatedObject(self, &kSnVerifyReqKey);
    NSURLSession *sess = objc_getAssociatedObject(self, &kSnVerifySessionKey);

    NSHTTPURLResponse *resp = nil;
    NSData *json = build_intercepted_response(origReq, origUrl, body, &resp);
    objc_setAssociatedObject(self, &kSnVerifyStateKey, @(NSURLSessionTaskStateCompleted), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    NSOperationQueue *q = sess.delegateQueue;
    if (q) {
        [q addOperationWithBlock:^{ cb(json, resp, nil); }];
    } else {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ cb(json, resp, nil); });
    }
}

static void fake_task_cancel(id self, SEL _cmd) {
    (void)_cmd;
    objc_setAssociatedObject(self, &kSnVerifyHandlerKey, nil, OBJC_ASSOCIATION_ASSIGN);
    objc_setAssociatedObject(self, &kSnVerifyStateKey, @(NSURLSessionTaskStateCanceling), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static void fake_task_suspend(id self, SEL _cmd) {
    (void)_cmd;
    objc_setAssociatedObject(self, &kSnVerifyStateKey, @(NSURLSessionTaskStateSuspended), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static NSURLSessionTaskState fake_task_state(id self, SEL _cmd) {
    (void)_cmd;
    NSNumber *n = objc_getAssociatedObject(self, &kSnVerifyStateKey);
    return n ? (NSURLSessionTaskState)[n integerValue] : NSURLSessionTaskStateSuspended;
}

static NSUInteger fake_task_identifier(id self, SEL _cmd) {
    (void)_cmd;
    NSNumber *n = objc_getAssociatedObject(self, &kSnVerifyTaskIdKey);
    return n ? [n unsignedIntegerValue] : 99001U;
}

static NSURLRequest *fake_task_request(id self, SEL _cmd) {
    (void)_cmd;
    return objc_getAssociatedObject(self, &kSnVerifyReqKey);
}

static NSURLResponse *fake_task_response(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return nil;
}

static NSProgress *fake_task_progress(id self, SEL _cmd) {
    (void)_cmd;
    NSProgress *p = objc_getAssociatedObject(self, &kSnVerifyProgressKey);
    if (!p) {
        p = [NSProgress progressWithTotalUnitCount:1];
        objc_setAssociatedObject(self, &kSnVerifyProgressKey, p, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return p;
}

static float fake_task_priority(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return NSURLSessionTaskPriorityDefault;
}

static void fake_task_set_priority(id self, SEL _cmd, float prio) {
    (void)self;
    (void)_cmd;
    (void)prio;
}

static Class ensure_fake_task_class(void) {
    if (g_fake_task_cls) return g_fake_task_cls;
    Class existing = objc_lookUpClass("VSPLocalURLTask");
    if (existing) {
        g_fake_task_cls = existing;
        return existing;
    }
    Class cls = objc_allocateClassPair([NSObject class], "VSPLocalURLTask", 0);
    if (!cls) return Nil;
    class_addMethod(cls, @selector(resume), (IMP)fake_task_resume, "v@:");
    class_addMethod(cls, @selector(cancel), (IMP)fake_task_cancel, "v@:");
    class_addMethod(cls, @selector(suspend), (IMP)fake_task_suspend, "v@:");
    class_addMethod(cls, @selector(state), (IMP)fake_task_state, "q@:");
    class_addMethod(cls, @selector(taskIdentifier), (IMP)fake_task_identifier, "Q@:");
    class_addMethod(cls, @selector(originalRequest), (IMP)fake_task_request, "@@:");
    class_addMethod(cls, @selector(currentRequest), (IMP)fake_task_request, "@@:");
    class_addMethod(cls, @selector(response), (IMP)fake_task_response, "@@:");
    class_addMethod(cls, @selector(progress), (IMP)fake_task_progress, "@@:");
    class_addMethod(cls, @selector(priority), (IMP)fake_task_priority, "f@:");
    class_addMethod(cls, @selector(setPriority:), (IMP)fake_task_set_priority, "v@:f");
    objc_registerClassPair(cls);
    g_fake_task_cls = cls;
    return cls;
}

static NSData *(*orig_nsurlconn_sync)(id, SEL, NSURLRequest *, NSURLResponse **, NSError **) = NULL;

static BOOL is_verify_receipt_url(NSURL *url) {
    if (!url) return NO;
    NSString *host = [[url host] lowercaseString] ?: @"";
    NSString *path = [[url path] lowercaseString] ?: @"";
    return ([host containsString:@"itunes.apple.com"] || [host containsString:@"storekit"]) &&
           [path containsString:@"verifyreceipt"];
}

static NSURL *hook_appStoreReceiptURL(id self, SEL _cmd) {
    if (self == [NSBundle mainBundle] && sn_config_get()->receipts_enabled) {
        NSURL *u = sn_receipt_ensure_file_url(nil);
        if (u) return u;
    }
    return orig_appStoreReceiptURL ? orig_appStoreReceiptURL(self, _cmd) : nil;
}

static bool trust_contains_our_cert(SecTrustRef trust, NSData **outDer) {
    if (outDer) *outDer = nil;
    if (!trust || (!g_spki_or_cert_sha256 && !g_xcode_cert_sha256)) return false;
    CFIndex cnt = SecTrustGetCertificateCount(trust);
    if (cnt <= 0 || cnt > 8) return false;
    CFArrayRef chain = SecTrustCopyCertificateChain(trust);
    if (!chain) return false;
    bool matched = false;
    for (CFIndex i = 0; i < CFArrayGetCount(chain); i++) {
        SecCertificateRef cert = (SecCertificateRef)CFArrayGetValueAtIndex(chain, i);
        if (!cert) continue;
        NSData *der = (__bridge_transfer NSData *)SecCertificateCopyData(cert);
        if (!der) continue;
        uint8_t digest[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256(der.bytes, (CC_LONG)der.length, digest);
        if (g_spki_or_cert_sha256 && memcmp(digest, g_spki_or_cert_sha256.bytes, sizeof(digest)) == 0) {
            if (outDer) *outDer = g_cert_der;
            matched = true;
            break;
        }
        if (g_xcode_cert_sha256 && memcmp(digest, g_xcode_cert_sha256.bytes, sizeof(digest)) == 0) {
            if (outDer) *outDer = g_xcode_cert_der;
            matched = true;
            break;
        }
    }
    CFRelease(chain);
    return matched;
}

static BOOL hook_SecTrustEvaluateWithError(SecTrustRef trust, CFErrorRef *error) {
    if (sn_config_get()->receipts_enabled && trust_contains_our_cert(trust, NULL)) {
        if (error) *error = NULL;
        sn_logf("RECEIPT", "SecTrustEvaluateWithError passed for synthetic cert");
        return YES;
    }
    return orig_SecTrustEvaluateWithError ? orig_SecTrustEvaluateWithError(trust, error) : NO;
}

static OSStatus hook_SecTrustEvaluate(SecTrustRef trust, SecTrustResultType *result) {
    if (sn_config_get()->receipts_enabled && trust_contains_our_cert(trust, NULL)) {
        if (result) *result = kSecTrustResultUnspecified;
        sn_logf("RECEIPT", "SecTrustEvaluate passed for synthetic cert");
        return errSecSuccess;
    }
    return orig_SecTrustEvaluate ? orig_SecTrustEvaluate(trust, result) : errSecParam;
}

static __attribute__((unused)) BOOL hook_SecTrustEvaluateAsyncWithError(SecTrustRef trust,
                                                dispatch_queue_t queue,
                                                void (^result)(SecTrustRef, bool, CFErrorRef)) {
    NSData *matchedDer = nil;
    if (sn_config_get()->receipts_enabled && trust_contains_our_cert(trust, &matchedDer)) {
        SecPolicyRef basic = SecPolicyCreateBasicX509();
        if (basic) {
            SecTrustSetPolicies(trust, basic);
            CFRelease(basic);
        }
        if (matchedDer.length > 0) {
            SecCertificateRef anchor = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)matchedDer);
            if (anchor) {
                SecTrustSetAnchorCertificates(trust, (__bridge CFArrayRef)@[(__bridge id)anchor]);
                SecTrustSetAnchorCertificatesOnly(trust, true);
                CFRelease(anchor);
            }
        }
        sn_logf("RECEIPT", "SecTrustEvaluateAsyncWithError reconfigured trust for synthetic cert");
    }
    return orig_SecTrustEvaluateAsyncWithError ? orig_SecTrustEvaluateAsyncWithError(trust, queue, result) : NO;
}

/* OpenSSL local receipt verification hooks (scoped to synthetic certs / PKCS#7). */
static int (*orig_PKCS7_verify)(void *, void *, void *, void *, void *, int) = NULL;
static int (*orig_X509_verify_cert)(void *) = NULL;
static void *(*p_X509_STORE_CTX_get0_cert)(void *) = NULL;
static int (*p_i2d_X509)(void *, unsigned char **) = NULL;
static void (*p_ERR_clear_error)(void) = NULL;

static int hook_PKCS7_verify(void *p7, void *certs, void *store, void *indata, void *out, int flags) {
    int rc = orig_PKCS7_verify ? orig_PKCS7_verify(p7, certs, store, indata, out, flags) : 0;
    if (rc == 1 || !orig_PKCS7_verify || !sn_config_get()->receipts_enabled) {
        return rc;
    }
    if (p_ERR_clear_error) p_ERR_clear_error();
    int rc2 = orig_PKCS7_verify(p7, certs, store, indata, out, flags | 0x20 /* PKCS7_NOVERIFY */ | 0x08 /* PKCS7_NOCHAIN */);
    if (rc2 == 1) {
        if (p_ERR_clear_error) p_ERR_clear_error();
        sn_logf("OPENSSL", "PKCS7_verify succeeded with NOVERIFY fallback");
        return 1;
    }
    return rc;
}

static int hook_X509_verify_cert(void *ctx) {
    int rc = orig_X509_verify_cert ? orig_X509_verify_cert(ctx) : 0;
    if (rc > 0 || !ctx || !sn_config_get()->receipts_enabled || !p_X509_STORE_CTX_get0_cert || !p_i2d_X509) {
        return rc;
    }
    void *x = p_X509_STORE_CTX_get0_cert(ctx);
    if (!x) return rc;
    int len = p_i2d_X509(x, NULL);
    if (len <= 0 || len > 4096) return rc;
    unsigned char stackBuf[4096];
    unsigned char *p = stackBuf;
    int written = p_i2d_X509(x, &p);
    if (written <= 0 || written > 4096) return rc;

    BOOL matched = NO;
    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_crypto_identity_locked();
    if (g_cert_der.length == (NSUInteger)written &&
        memcmp(g_cert_der.bytes, stackBuf, (size_t)written) == 0) {
        matched = YES;
    } else if (g_xcode_cert_der.length == (NSUInteger)written &&
               memcmp(g_xcode_cert_der.bytes, stackBuf, (size_t)written) == 0) {
        matched = YES;
    }
    os_unfair_lock_unlock(&g_rcpt_lock);

    if (matched) {
        if (p_ERR_clear_error) p_ERR_clear_error();
        sn_logf("OPENSSL", "X509_verify_cert matched synthetic receipt cert");
        return 1;
    }
    return rc;
}

static id make_intercepted_task(NSURLSession *session, NSURLRequest *origReq, NSURL *origUrl, NSData *reqBody,
                                void (^completionHandler)(NSData *, NSURLResponse *, NSError *)) {
    Class cls = ensure_fake_task_class();
    id task = cls ? [[cls alloc] init] : nil;
    if (task && completionHandler) {
        objc_setAssociatedObject(task, &kSnVerifyHandlerKey, [completionHandler copy], OBJC_ASSOCIATION_COPY_NONATOMIC);
        if (reqBody) objc_setAssociatedObject(task, &kSnVerifyBodyKey, reqBody, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        if (origUrl) objc_setAssociatedObject(task, &kSnVerifyUrlKey, origUrl, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        if (origReq) objc_setAssociatedObject(task, &kSnVerifyReqKey, origReq, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        objc_setAssociatedObject(task, &kSnVerifySessionKey, session, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        objc_setAssociatedObject(task, &kSnVerifyStateKey, @(NSURLSessionTaskStateSuspended), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        objc_setAssociatedObject(task, &kSnVerifyTaskIdKey, @(atomic_fetch_add(&g_fake_task_seq, 1U)), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return task;
}

static BOOL is_interesting_iap_url(NSURL *url) {
    if (!url || !sn_config_get()->debug_log) return NO;
    NSString *h = [[url host] lowercaseString] ?: @"";
    NSString *p = [[url path] lowercaseString] ?: @"";
    NSString *s = [[url absoluteString] lowercaseString] ?: @"";
    if ([s containsString:@"adapty"] || [s containsString:@"revenuecat"] ||
        [s containsString:@"apphud"] ||
        [s containsString:@"qonversion"] || [s containsString:@"superwall"] ||
        [s containsString:@"billing"] || [s containsString:@"validate-restore"] ||
        [s containsString:@"account-snapshot"] || [s containsString:@"receipt-ownership"] ||
        [s containsString:@"verify"] || [s containsString:@"purchase"] ||
        [s containsString:@"receipt"] || [s containsString:@"subscription"] ||
        [s containsString:@"entitlement"] || [s containsString:@"balance"] ||
        [s containsString:@"credit"] || [s containsString:@"virtual_currenc"] ||
        [s containsString:@"wallet"] || [s containsString:@"quota"]) {
        return YES;
    }
    if (![url.scheme.lowercaseString hasPrefix:@"http"]) return NO;
    if ([h containsString:@"apple.com"] || [h containsString:@"mzstatic.com"] ||
        [h containsString:@"icloud.com"] || [h containsString:@"google"] ||
        [h containsString:@"gstatic.com"] || [h containsString:@"firebase"] ||
        [h containsString:@"crashlytics"] || [h containsString:@"appsflyer"] ||
        [h containsString:@"amplitude"] || [h containsString:@"app-analytics"] ||
        [h containsString:@"app-ads"] || [h containsString:@"pawwalls.com"] ||
        [h containsString:@"branch.io"] || [h containsString:@"adjust.com"] ||
        [h containsString:@"sentry.io"] || [h containsString:@"mixpanel.com"]) {
        return NO;
    }
    if ([p hasSuffix:@".png"] || [p hasSuffix:@".jpg"] || [p hasSuffix:@".jpeg"] ||
        [p hasSuffix:@".webp"] || [p hasSuffix:@".heic"] || [p hasSuffix:@".mp4"] ||
        [p hasSuffix:@".mov"] || [p hasSuffix:@".gif"] || [p hasSuffix:@".svg"] ||
        [p hasSuffix:@".ttf"] || [p hasSuffix:@".otf"] || [p hasSuffix:@".css"] ||
        [p hasSuffix:@".js"] || [p hasSuffix:@".woff2"]) {
        return NO;
    }
    return h.length > 0;
}

static void log_net_req(const char *tag, NSURLRequest *req, NSData *body) {
    if (!req || !is_interesting_iap_url(req.URL)) return;
    NSData *b = body ?: req.HTTPBody;
    char preview[1201];
    preview[0] = '\0';
    if (b.length > 0) {
        size_t n = b.length < 1200 ? b.length : 1200;
        const uint8_t *p = (const uint8_t *)b.bytes;
        for (size_t i = 0; i < n; i++) {
            preview[i] = (p[i] >= 0x20 && p[i] < 0x7f) ? (char)p[i] : '.';
        }
        preview[n] = '\0';
    }
    NSDictionary<NSString *, NSString *> *hdrs = req.allHTTPHeaderFields;
    if (hdrs.count > 0 && sn_config_get()->debug_log) {
        NSMutableString *hs = [NSMutableString string];
        for (NSString *k in hdrs) {
            NSString *kl = [k lowercaseString];
            if ([kl hasPrefix:@"x-"] || [kl isEqualToString:@"user-agent"] ||
                [kl isEqualToString:@"authorization"] || [kl isEqualToString:@"content-type"]) {
                if (hs.length > 0) [hs appendString:@", "];
                [hs appendFormat:@"%@=%@", k, hdrs[k]];
            }
        }
        if (hs.length > 0) {
            sn_logf("NET", "%s %s %s hdrs=[%s] body(%lu)=%s", tag, [req.HTTPMethod ?: @"GET" UTF8String],
                    [req.URL.absoluteString UTF8String], [hs UTF8String], (unsigned long)b.length, preview);
            return;
        }
    }
    sn_logf("NET", "%s %s %s body(%lu)=%s", tag, [req.HTTPMethod ?: @"GET" UTF8String],
            [req.URL.absoluteString UTF8String], (unsigned long)b.length, preview);
}

static id hook_dataTaskWithRequest_ch(id self, SEL _cmd, NSURLRequest *req,
                                       void (^completionHandler)(NSData *, NSURLResponse *, NSError *)) {
    if (is_adapty_profile_url(req.URL)) {
        record_adapty_profile_id_from_url(req.URL, req);
    }
    record_rc_user_id_from_url(req.URL);
    if (sn_config_get()->receipts_enabled && is_verify_receipt_url(req.URL) && completionHandler) {
        sn_logf("VERIFY", "Intercepted dataTask verifyReceipt: %s", [req.URL.absoluteString UTF8String]);
        return make_intercepted_task((NSURLSession *)self, req, req.URL, req.HTTPBody, completionHandler);
    }
    if (sn_config_get()->receipts_enabled && should_intercept_adapty_url(req.URL) && completionHandler) {
        log_net_req("adapty_intercept", req, nil);
        return make_intercepted_task((NSURLSession *)self, req, req.URL, req.HTTPBody, completionHandler);
    }
    if (sn_config_get()->receipts_enabled && should_intercept_rc_request(req, req.URL, nil) && completionHandler) {
        log_net_req("rc_intercept", req, nil);
        return make_intercepted_task((NSURLSession *)self, req, req.URL, req.HTTPBody, completionHandler);
    }
    if (sn_config_get()->receipts_enabled &&
        (is_apphud_subscriptions_url(req.URL) || is_qonv_purchase_url(req.URL)) &&
        completionHandler) {
        log_net_req("sdk_intercept", req, nil);
        return make_intercepted_task((NSURLSession *)self, req, req.URL, req.HTTPBody, completionHandler);
    }
    if (sn_config_get()->receipts_enabled && is_passthrough_patch_url(req.URL) && completionHandler) {
        log_net_req("sdk_patch", req, nil);
        NSMutableURLRequest *mutReq = [req mutableCopy];
        [NSURLProtocol setProperty:@YES forKey:@"VSPHandled" inRequest:mutReq];
        NSURL *u = req.URL;
        NSData *reqBody = read_request_body(req, nil);
        void (^wrapped)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *resp, NSError *err) {
            NSData *outData = data;
            NSURLResponse *outResp = resp;
            NSError *outErr = err;
            handle_passthrough_completion(mutReq, u, reqBody, data, resp, err, &outData, &outResp, &outErr);
            completionHandler(outData, outResp, outErr);
        };
        return orig_dataTaskWithRequest_ch(self, _cmd, mutReq, wrapped);
    }
    if (is_interesting_iap_url(req.URL) || is_adapty_products_url(req.URL) || is_rc_mapping_url(req.URL)) {
        log_net_req("dataTask_ch", req, nil);
        if (completionHandler) {
            NSURL *u = req.URL;
            BOOL isProdList = is_adapty_products_url(u);
            BOOL isRcMap = is_rc_mapping_url(u);
            void (^wrapped)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *resp, NSError *err) {
                if (isProdList && !err && data.length > 0) {
                    learn_adapty_products(data);
                }
                if (isRcMap && !err && data.length > 0) {
                    learn_rc_product_entitlement_mapping(data);
                }
                if (sn_config_get()->debug_log) {
                    NSInteger st = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : -1;
                    char rp[385];
                    rp[0] = '\0';
                    if (data.length > 0) {
                        size_t n = data.length < 384 ? data.length : 384;
                        const uint8_t *p = (const uint8_t *)data.bytes;
                        for (size_t i = 0; i < n; i++) rp[i] = (p[i] >= 0x20 && p[i] < 0x7f) ? (char)p[i] : '.';
                        rp[n] = '\0';
                    }
                    sn_logf("NET", "resp status=%ld err=%s url=%s data(%lu)=%s", (long)st,
                            err ? [[err localizedDescription] UTF8String] : "nil",
                            [u.absoluteString UTF8String], (unsigned long)data.length, rp);
                }
                completionHandler(data, resp, err);
            };
            return orig_dataTaskWithRequest_ch(self, _cmd, req, wrapped);
        }
    }
    return orig_dataTaskWithRequest_ch(self, _cmd, req, completionHandler);
}

static id hook_dataTaskWithRequest(id self, SEL _cmd, NSURLRequest *req) {
    if (is_interesting_iap_url(req.URL)) {
        log_net_req("dataTask_del", req, nil);
    }
    return orig_dataTaskWithRequest(self, _cmd, req);
}

static id hook_dataTaskWithURL_ch(id self, SEL _cmd, NSURL *url,
                                   void (^completionHandler)(NSData *, NSURLResponse *, NSError *)) {
    if (sn_config_get()->receipts_enabled && is_verify_receipt_url(url) && completionHandler) {
        sn_logf("VERIFY", "Intercepted URL verifyReceipt: %s", [url.absoluteString UTF8String]);
        return make_intercepted_task((NSURLSession *)self, [NSURLRequest requestWithURL:url], url, nil, completionHandler);
    }
    return orig_dataTaskWithURL_ch(self, _cmd, url, completionHandler);
}

static id hook_uploadTaskWithRequest_fromData_ch(id self, SEL _cmd, NSURLRequest *req, NSData *bodyData,
                                                   void (^completionHandler)(NSData *, NSURLResponse *, NSError *)) {
    if (sn_config_get()->receipts_enabled && is_verify_receipt_url(req.URL) && completionHandler) {
        sn_logf("VERIFY", "Intercepted uploadTask verifyReceipt: %s", [req.URL.absoluteString UTF8String]);
        return make_intercepted_task((NSURLSession *)self, req, req.URL, bodyData ?: req.HTTPBody, completionHandler);
    }
    if (sn_config_get()->receipts_enabled &&
        (is_apphud_subscriptions_url(req.URL) || is_qonv_purchase_url(req.URL)) &&
        completionHandler) {
        log_net_req("sdk_upload_intercept", req, bodyData);
        return make_intercepted_task((NSURLSession *)self, req, req.URL, bodyData ?: req.HTTPBody, completionHandler);
    }
    if (is_interesting_iap_url(req.URL)) {
        log_net_req("upload_ch", req, bodyData);
    }
    return orig_uploadTaskWithRequest_fromData_ch(self, _cmd, req, bodyData, completionHandler);
}

static id hook_uploadTaskWithRequest_fromData(id self, SEL _cmd, NSURLRequest *req, NSData *bodyData) {
    if (is_interesting_iap_url(req.URL)) {
        log_net_req("upload_del", req, bodyData);
    }
    return orig_uploadTaskWithRequest_fromData(self, _cmd, req, bodyData);
}

static NSData *hook_nsurlconn_sync(id self, SEL _cmd, NSURLRequest *req, NSURLResponse **resp, NSError **err) {
    if (sn_config_get()->receipts_enabled && is_verify_receipt_url(req.URL)) {
        sn_logf("VERIFY", "Intercepted NSURLConnection verifyReceipt: %s", [req.URL.absoluteString UTF8String]);
        if (resp) {
            *resp = [[NSHTTPURLResponse alloc] initWithURL:req.URL
                                                statusCode:200
                                               HTTPVersion:@"HTTP/1.1"
                                              headerFields:@{@"Content-Type": @"application/json"}];
        }
        if (err) *err = nil;
        return sn_receipt_build_verify_json(req.HTTPBody);
    }
    return orig_nsurlconn_sync ? orig_nsurlconn_sync(self, _cmd, req, resp, err) : nil;
}

static NSArray<Class> *(*orig_cfg_protocolClasses)(id, SEL) = NULL;
static NSArray<Class> *(*orig_cfcfg_protocolClasses)(id, SEL) = NULL;
static NSURLSessionConfiguration *(*orig_defaultSessionConfig)(id, SEL) = NULL;
static NSURLSessionConfiguration *(*orig_ephemeralSessionConfig)(id, SEL) = NULL;
static id (*orig_sessionWithConfig)(id, SEL, NSURLSessionConfiguration *) = NULL;
static id (*orig_sessionWithConfig_del_q)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *) = NULL;
static id (*orig_local_dataTaskWithRequest)(id, SEL, NSURLRequest *) = NULL;

static char kSnProtoTaskKey;

static NSURLSession *vsp_passthrough_session(void) {
    static NSURLSession *s_sess = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURLSessionConfiguration *cfg = orig_defaultSessionConfig
            ? orig_defaultSessionConfig([NSURLSessionConfiguration class], @selector(defaultSessionConfiguration))
            : [NSURLSessionConfiguration defaultSessionConfiguration];
        if (cfg) {
            cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
            cfg.URLCache = nil;
        }
        s_sess = orig_sessionWithConfig
            ? orig_sessionWithConfig([NSURLSession class], @selector(sessionWithConfiguration:), cfg)
            : [NSURLSession sessionWithConfiguration:cfg];
    });
    return s_sess;
}

static BOOL should_protocol_intercept_req(NSURLRequest *req) {
    NSURL *url = req.URL;
    if (!url || !sn_config_get()->receipts_enabled) return NO;
    return is_verify_receipt_url(url) ||
           should_intercept_adapty_url(url) ||
           should_intercept_rc_request(req, url, nil) ||
           is_apphud_subscriptions_url(url) ||
           is_qonv_purchase_url(url) ||
           is_passthrough_patch_url(url);
}

@interface VSPURLProtocol : NSURLProtocol
@end

@implementation VSPURLProtocol

+ (BOOL)canInitWithTask:(NSURLSessionTask *)task {
    NSURLRequest *req = task.currentRequest ?: task.originalRequest;
    if (!req) return NO;
    if ([NSURLProtocol propertyForKey:@"VSPHandled" inRequest:req]) return NO;
    return should_protocol_intercept_req(req);
}

+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    if (!request) return NO;
    if ([NSURLProtocol propertyForKey:@"VSPHandled" inRequest:request]) return NO;
    return should_protocol_intercept_req(request);
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {
    return request;
}

- (void)startLoading {
    NSURLRequest *req = self.request;
    NSURL *url = req.URL;
    NSData *body = read_request_body(req, nil);

    if (is_passthrough_patch_url(url)) {
        NSMutableURLRequest *fwd = [req mutableCopy];
        if (!fwd.HTTPBody && body.length > 0) {
            fwd.HTTPBody = body;
            fwd.HTTPBodyStream = nil;
        }
        [NSURLProtocol setProperty:@YES forKey:@"VSPHandled" inRequest:fwd];
        sn_logf("VERIFY", "VSPURLProtocol passthrough %s %s body(%lu)",
                [req.HTTPMethod ?: @"GET" UTF8String],
                [url.absoluteString UTF8String],
                (unsigned long)body.length);
        NSURLSession *sess = vsp_passthrough_session();
        NSURLSessionDataTask *task = nil;
        if (orig_dataTaskWithRequest_ch) {
            task = orig_dataTaskWithRequest_ch(sess, @selector(dataTaskWithRequest:completionHandler:), fwd,
                                               ^(NSData *data, NSURLResponse *resp, NSError *err) {
                objc_setAssociatedObject(self, &kSnProtoTaskKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                NSData *outData = data;
                NSURLResponse *outResp = resp;
                NSError *outErr = err;
                handle_passthrough_completion(fwd, url, body, data, resp, err, &outData, &outResp, &outErr);
                if (outErr) {
                    [self.client URLProtocol:self didFailWithError:outErr];
                    return;
                }
                if (outResp) {
                    [self.client URLProtocol:self didReceiveResponse:outResp cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                }
                if (outData.length > 0) {
                    [self.client URLProtocol:self didLoadData:outData];
                }
                [self.client URLProtocolDidFinishLoading:self];
            });
        } else {
            task = [sess dataTaskWithRequest:fwd completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
                objc_setAssociatedObject(self, &kSnProtoTaskKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                NSData *outData = data;
                NSURLResponse *outResp = resp;
                NSError *outErr = err;
                handle_passthrough_completion(fwd, url, body, data, resp, err, &outData, &outResp, &outErr);
                if (outErr) {
                    [self.client URLProtocol:self didFailWithError:outErr];
                    return;
                }
                if (outResp) {
                    [self.client URLProtocol:self didReceiveResponse:outResp cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                }
                if (outData.length > 0) {
                    [self.client URLProtocol:self didLoadData:outData];
                }
                [self.client URLProtocolDidFinishLoading:self];
            }];
        }
        objc_setAssociatedObject(self, &kSnProtoTaskKey, task, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [task resume];
        return;
    }

    sn_logf("VERIFY", "VSPURLProtocol intercepted %s %s body(%lu)",
            [req.HTTPMethod ?: @"GET" UTF8String],
            [url.absoluteString UTF8String],
            (unsigned long)body.length);
    NSHTTPURLResponse *resp = nil;
    NSData *json = build_intercepted_response(req, url, body, &resp);
    [self.client URLProtocol:self didReceiveResponse:resp cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    [self.client URLProtocol:self didLoadData:json];
    [self.client URLProtocolDidFinishLoading:self];
}

- (void)stopLoading {
    NSURLSessionDataTask *task = objc_getAssociatedObject(self, &kSnProtoTaskKey);
    if (task) {
        [task cancel];
        objc_setAssociatedObject(self, &kSnProtoTaskKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
}

@end

static NSArray<Class> *prepend_vsp_protocol(NSArray<Class> *existing) {
    Class proto = [VSPURLProtocol class];
    if (!proto) return existing;
    if (existing && [existing containsObject:proto]) return existing;
    NSMutableArray<Class> *arr = [NSMutableArray arrayWithObject:proto];
    if (existing.count > 0) [arr addObjectsFromArray:existing];
    return arr;
}

static NSArray<Class> *hook_cfg_protocolClasses(id self, SEL _cmd) {
    NSArray<Class> *orig = orig_cfg_protocolClasses ? orig_cfg_protocolClasses(self, _cmd) : nil;
    return prepend_vsp_protocol(orig);
}

static NSArray<Class> *hook_cfcfg_protocolClasses(id self, SEL _cmd) {
    NSArray<Class> *orig = orig_cfcfg_protocolClasses ? orig_cfcfg_protocolClasses(self, _cmd) : nil;
    return prepend_vsp_protocol(orig);
}

static NSURLSessionConfiguration *hook_defaultSessionConfig(id self, SEL _cmd) {
    NSURLSessionConfiguration *cfg = orig_defaultSessionConfig ? orig_defaultSessionConfig(self, _cmd) : nil;
    if (cfg) cfg.protocolClasses = prepend_vsp_protocol(cfg.protocolClasses);
    return cfg;
}

static NSURLSessionConfiguration *hook_ephemeralSessionConfig(id self, SEL _cmd) {
    NSURLSessionConfiguration *cfg = orig_ephemeralSessionConfig ? orig_ephemeralSessionConfig(self, _cmd) : nil;
    if (cfg) cfg.protocolClasses = prepend_vsp_protocol(cfg.protocolClasses);
    return cfg;
}

static id hook_sessionWithConfig(id self, SEL _cmd, NSURLSessionConfiguration *cfg) {
    if (cfg) cfg.protocolClasses = prepend_vsp_protocol(cfg.protocolClasses);
    return orig_sessionWithConfig ? orig_sessionWithConfig(self, _cmd, cfg) : nil;
}

static char kSnDelDataKey;
typedef struct {
    Class cls;
    IMP orig_recv;
    IMP orig_comp;
} vsp_del_rec_t;
static vsp_del_rec_t g_del_recs[16];
static size_t g_del_rec_cnt = 0;

static IMP find_orig_del_imp(id self, bool is_comp) {
    Class c = object_getClass(self);
    os_unfair_lock_lock(&g_rcpt_lock);
    IMP res = NULL;
    while (c && !res) {
        for (size_t i = 0; i < g_del_rec_cnt; i++) {
            if (g_del_recs[i].cls == c) {
                res = is_comp ? g_del_recs[i].orig_comp : g_del_recs[i].orig_recv;
                break;
            }
        }
        c = class_getSuperclass(c);
    }
    os_unfair_lock_unlock(&g_rcpt_lock);
    return res;
}

static void hook_del_didReceiveData(id self, SEL _cmd, NSURLSession *session,
                                    NSURLSessionDataTask *task, NSData *data) {
    if (sn_config_get()->debug_log && task && data.length > 0) {
        NSURL *u = task.originalRequest.URL ?: task.currentRequest.URL;
        if (is_interesting_iap_url(u)) {
            NSMutableData *buf = objc_getAssociatedObject(task, &kSnDelDataKey);
            if (!buf) {
                buf = [NSMutableData data];
                objc_setAssociatedObject(task, &kSnDelDataKey, buf, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            }
            if (buf.length < 4096) {
                [buf appendData:data];
            }
        }
    }
    IMP orig = find_orig_del_imp(self, false);
    if (orig) ((void (*)(id, SEL, NSURLSession *, NSURLSessionDataTask *, NSData *))orig)(self, _cmd, session, task, data);
}

static void hook_del_didComplete(id self, SEL _cmd, NSURLSession *session,
                                 NSURLSessionTask *task, NSError *err) {
    if (sn_config_get()->debug_log && task) {
        NSURL *u = task.originalRequest.URL ?: task.currentRequest.URL;
        if (is_interesting_iap_url(u)) {
            NSMutableData *buf = objc_getAssociatedObject(task, &kSnDelDataKey);
            NSURLResponse *resp = task.response;
            NSInteger st = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : -1;
            char rp[1025];
            rp[0] = '\0';
            if (buf.length > 0) {
                size_t n = buf.length < 1024 ? buf.length : 1024;
                const uint8_t *p = (const uint8_t *)buf.bytes;
                for (size_t i = 0; i < n; i++) rp[i] = (p[i] >= 0x20 && p[i] < 0x7f) ? (char)p[i] : '.';
                rp[n] = '\0';
            }
            sn_logf("NET", "del_resp status=%ld err=%s url=%s data(%lu)=%s", (long)st,
                    err ? [[err localizedDescription] UTF8String] : "nil",
                    [u.absoluteString UTF8String], (unsigned long)buf.length, rp);
            objc_setAssociatedObject(task, &kSnDelDataKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
    }
    IMP orig = find_orig_del_imp(self, true);
    if (orig) ((void (*)(id, SEL, NSURLSession *, NSURLSessionTask *, NSError *))orig)(self, _cmd, session, task, err);
}

static void install_delegate_debug_hooks(id delegate) {
    if (!delegate || !sn_config_get()->debug_log) return;
    Class cls = object_getClass(delegate);
    if (!cls) return;
    os_unfair_lock_lock(&g_rcpt_lock);
    for (size_t i = 0; i < g_del_rec_cnt; i++) {
        if (g_del_recs[i].cls == cls) {
            os_unfair_lock_unlock(&g_rcpt_lock);
            return;
        }
    }
    if (g_del_rec_cnt >= sizeof(g_del_recs) / sizeof(g_del_recs[0])) {
        os_unfair_lock_unlock(&g_rcpt_lock);
        return;
    }
    size_t idx = g_del_rec_cnt++;
    g_del_recs[idx].cls = cls;
    g_del_recs[idx].orig_recv = NULL;
    g_del_recs[idx].orig_comp = NULL;
    os_unfair_lock_unlock(&g_rcpt_lock);

    IMP origR = NULL;
    if (class_getInstanceMethod(cls, @selector(URLSession:dataTask:didReceiveData:))) {
        sn_swizzle_instance(cls, @selector(URLSession:dataTask:didReceiveData:),
                            (IMP)hook_del_didReceiveData, &origR);
        g_del_recs[idx].orig_recv = origR;
    }
    IMP origC = NULL;
    if (class_getInstanceMethod(cls, @selector(URLSession:task:didCompleteWithError:))) {
        sn_swizzle_instance(cls, @selector(URLSession:task:didCompleteWithError:),
                            (IMP)hook_del_didComplete, &origC);
        g_del_recs[idx].orig_comp = origC;
    }
}

static id hook_sessionWithConfig_del_q(id self, SEL _cmd, NSURLSessionConfiguration *cfg,
                                        id delegate, NSOperationQueue *queue) {
    if (cfg) cfg.protocolClasses = prepend_vsp_protocol(cfg.protocolClasses);
    install_delegate_debug_hooks(delegate);
    return orig_sessionWithConfig_del_q ? orig_sessionWithConfig_del_q(self, _cmd, cfg, delegate, queue) : nil;
}

static id hook_local_dataTaskWithRequest(id self, SEL _cmd, NSURLRequest *req) {
    if (is_adapty_profile_url(req.URL)) {
        record_adapty_profile_id_from_url(req.URL, req);
    }
    record_rc_user_id_from_url(req.URL);
    if (is_interesting_iap_url(req.URL)) {
        log_net_req("local_dataTask", req, nil);
    }
    return orig_local_dataTaskWithRequest ? orig_local_dataTaskWithRequest(self, _cmd, req) : nil;
}

void sn_receipt_install_hooks(void) {
    static bool installed = false;
    if (installed) return;
    installed = true;

    os_unfair_lock_lock(&g_rcpt_lock);
    ensure_persisted_loaded_locked();
    os_unfair_lock_unlock(&g_rcpt_lock);

    [NSURLProtocol registerClass:[VSPURLProtocol class]];

    sn_swizzle_instance([NSBundle class], @selector(appStoreReceiptURL),
                        (IMP)hook_appStoreReceiptURL, (IMP *)&orig_appStoreReceiptURL);

    orig_SecTrustEvaluateWithError = (BOOL (*)(SecTrustRef, CFErrorRef *))dlsym(RTLD_DEFAULT, "SecTrustEvaluateWithError");
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    orig_SecTrustEvaluate = (OSStatus (*)(SecTrustRef, SecTrustResultType *))dlsym(RTLD_DEFAULT, "SecTrustEvaluate");
#pragma clang diagnostic pop
    orig_PKCS7_verify = (int (*)(void *, void *, void *, void *, void *, int))dlsym(RTLD_DEFAULT, "PKCS7_verify");
    orig_X509_verify_cert = (int (*)(void *))dlsym(RTLD_DEFAULT, "X509_verify_cert");
    p_X509_STORE_CTX_get0_cert = (void *(*)(void *))dlsym(RTLD_DEFAULT, "X509_STORE_CTX_get0_cert");
    p_i2d_X509 = (int (*)(void *, unsigned char **))dlsym(RTLD_DEFAULT, "i2d_X509");
    p_ERR_clear_error = (void (*)(void))dlsym(RTLD_DEFAULT, "ERR_clear_error");

    sn_rebind_pair_t trustPairs[4];
    size_t trustCnt = 0;
    if (orig_SecTrustEvaluateWithError) {
        trustPairs[trustCnt++] = (sn_rebind_pair_t){ "SecTrustEvaluateWithError", (void *)orig_SecTrustEvaluateWithError, (void *)hook_SecTrustEvaluateWithError };
    }
    if (orig_SecTrustEvaluate) {
        trustPairs[trustCnt++] = (sn_rebind_pair_t){ "SecTrustEvaluate", (void *)orig_SecTrustEvaluate, (void *)hook_SecTrustEvaluate };
    }
    if (orig_PKCS7_verify) {
        trustPairs[trustCnt++] = (sn_rebind_pair_t){ "PKCS7_verify", (void *)orig_PKCS7_verify, (void *)hook_PKCS7_verify };
    }
    if (orig_X509_verify_cert) {
        trustPairs[trustCnt++] = (sn_rebind_pair_t){ "X509_verify_cert", (void *)orig_X509_verify_cert, (void *)hook_X509_verify_cert };
    }
    if (trustCnt > 0) {
        sn_rebind_app_images(trustPairs, trustCnt, sn_self_image_base());
    }

#ifndef VSP_JAILED
    void *ek = dlopen("/var/jb/usr/lib/libellekit.dylib", RTLD_LAZY);
    void (*hookfn)(void *, void *, void **) = ek ? (void (*)(void *, void *, void **))dlsym(ek, "MSHookFunction") : NULL;
    void *secAsync = dlsym(RTLD_DEFAULT, "SecTrustEvaluateAsyncWithError");
    if (hookfn && secAsync) {
        hookfn(secAsync, (void *)hook_SecTrustEvaluateAsyncWithError, (void **)&orig_SecTrustEvaluateAsyncWithError);
    }
#endif

    Class cfgCls = [NSURLSessionConfiguration class];
    sn_swizzle_class(cfgCls, @selector(defaultSessionConfiguration),
                     (IMP)hook_defaultSessionConfig, (IMP *)&orig_defaultSessionConfig);
    sn_swizzle_class(cfgCls, @selector(ephemeralSessionConfiguration),
                     (IMP)hook_ephemeralSessionConfig, (IMP *)&orig_ephemeralSessionConfig);
    sn_swizzle_instance(cfgCls, @selector(protocolClasses),
                        (IMP)hook_cfg_protocolClasses, (IMP *)&orig_cfg_protocolClasses);
    Class cfCfgCls = NSClassFromString(@"__NSCFURLSessionConfiguration");
    if (cfCfgCls && cfCfgCls != cfgCls) {
        Method mBase = class_getInstanceMethod(cfgCls, @selector(protocolClasses));
        Method mSub = class_getInstanceMethod(cfCfgCls, @selector(protocolClasses));
        if (mSub && mSub != mBase) {
            sn_swizzle_instance(cfCfgCls, @selector(protocolClasses),
                                (IMP)hook_cfcfg_protocolClasses, (IMP *)&orig_cfcfg_protocolClasses);
        }
    }

    Class sessCls = [NSURLSession class];
    sn_swizzle_class(sessCls, @selector(sessionWithConfiguration:),
                     (IMP)hook_sessionWithConfig, (IMP *)&orig_sessionWithConfig);
    sn_swizzle_class(sessCls, @selector(sessionWithConfiguration:delegate:delegateQueue:),
                     (IMP)hook_sessionWithConfig_del_q, (IMP *)&orig_sessionWithConfig_del_q);
    sn_swizzle_instance(sessCls, @selector(dataTaskWithRequest:completionHandler:),
                        (IMP)hook_dataTaskWithRequest_ch, (IMP *)&orig_dataTaskWithRequest_ch);
    sn_swizzle_instance(sessCls, @selector(dataTaskWithRequest:),
                        (IMP)hook_dataTaskWithRequest, (IMP *)&orig_dataTaskWithRequest);
    sn_swizzle_instance(sessCls, @selector(dataTaskWithURL:completionHandler:),
                        (IMP)hook_dataTaskWithURL_ch, (IMP *)&orig_dataTaskWithURL_ch);
    sn_swizzle_instance(sessCls, @selector(uploadTaskWithRequest:fromData:completionHandler:),
                        (IMP)hook_uploadTaskWithRequest_fromData_ch, (IMP *)&orig_uploadTaskWithRequest_fromData_ch);
    sn_swizzle_instance(sessCls, @selector(uploadTaskWithRequest:fromData:),
                        (IMP)hook_uploadTaskWithRequest_fromData, (IMP *)&orig_uploadTaskWithRequest_fromData);

    Class localSessCls = NSClassFromString(@"__NSURLSessionLocal");
    if (localSessCls && localSessCls != sessCls) {
        Method mBase = class_getInstanceMethod(sessCls, @selector(dataTaskWithRequest:));
        Method mSub = class_getInstanceMethod(localSessCls, @selector(dataTaskWithRequest:));
        if (mSub && mSub != mBase) {
            sn_swizzle_instance(localSessCls, @selector(dataTaskWithRequest:),
                                (IMP)hook_local_dataTaskWithRequest, (IMP *)&orig_local_dataTaskWithRequest);
        }
    }

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    sn_swizzle_class([NSURLConnection class], @selector(sendSynchronousRequest:returningResponse:error:),
                     (IMP)hook_nsurlconn_sync, (IMP *)&orig_nsurlconn_sync);
#pragma clang diagnostic pop
}

#ifdef VSP_UNIT_TEST
void vsp_test_reset_state(void) {
    os_unfair_lock_lock(&g_rcpt_lock);
    g_persisted_loaded = true;
    g_purchased_products = [NSMutableOrderedSet orderedSet];
    g_active_purchases = [NSMutableOrderedSet orderedSet];
    g_product_subs = [NSMutableDictionary dictionary];
    g_product_txids = [NSMutableDictionary dictionary];
    g_adapty_access_levels = [NSMutableDictionary dictionary];
    g_rc_entitlements_by_product = [NSMutableDictionary dictionary];
    g_apphud_user_id = nil;
    g_apphud_internal_id = nil;
    g_apphud_group_by_product = [NSMutableDictionary dictionary];
    g_apphud_cached_paywalls = nil;
    g_apphud_cached_placements = nil;
    g_apphud_cached_currency = nil;
    g_qonv_uid = nil;
    g_qonv_store_to_qid = [NSMutableDictionary dictionary];
    g_qonv_qid_to_entitlements = [NSMutableDictionary dictionary];
    g_qonv_cached_products = nil;
    g_qonv_cached_user_products = nil;
    g_qonv_cached_offerings = nil;
    g_qonv_cached_products_permissions = nil;
    [[NSFileManager defaultManager] removeItemAtURL:persisted_purchases_url() error:nil];
    os_unfair_lock_unlock(&g_rcpt_lock);
}

uint32_t vsp_test_url_flags(NSURL *url) {
    uint32_t f = 0;
    if (is_apphud_subscriptions_url(url)) f |= (1U << 0);
    if (is_apphud_customers_url(url)) f |= (1U << 1);
    if (is_apphud_learn_url(url)) f |= (1U << 2);
    if (is_qonv_init_url(url)) f |= (1U << 3);
    if (is_qonv_purchase_url(url)) f |= (1U << 4);
    if (is_passthrough_patch_url(url)) f |= (1U << 5);
    return f;
}

void vsp_test_learn_apphud(NSData *data) {
    learn_apphud_from_response_data(data);
}

NSData *vsp_test_build_apphud_json(NSURLRequest *req, NSURL *url, NSData *body) {
    return build_apphud_user_json(req, url, body);
}

NSData *vsp_test_patch_apphud_customers(NSData *origData, NSURLRequest *req, NSURL *url, NSData *body) {
    return patch_apphud_customers_response(origData, req, url, body);
}

NSData *vsp_test_build_qonv_json(NSURLRequest *req, NSURL *url, NSData *body) {
    return build_qonv_response_json(req, url, body);
}

NSData *vsp_test_patch_qonv_init(NSData *origData, NSURLRequest *req, NSURL *url, NSData *body) {
    return patch_qonv_init_response(origData, req, url, body);
}

NSData *vsp_test_build_intercepted_resp(NSURLRequest *req, NSURL *url, NSData *body, NSHTTPURLResponse **outResp) {
    return build_intercepted_response(req, url, body, outResp);
}

NSHTTPURLResponse *vsp_test_rebuilt_resp(NSHTTPURLResponse *origResp, NSURL *url, NSURLRequest *req, NSData *newBody) {
    return vsp_rebuilt_http_response(origResp, url, req, newBody);
}

NSString *vsp_test_generate_app_tx_jws(void) {
    return sn_receipt_generate_app_transaction_jws();
}
#endif
