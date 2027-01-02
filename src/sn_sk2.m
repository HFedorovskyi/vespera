#import "sn_sk2.h"
#import "sn_config.h"
#import "sn_receipt.h"

#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/lock.h>
#include <os/log.h>
#include <stdatomic.h>

static id (*orig_storeKitService)(id, SEL, id) = NULL;
static id (*orig_productService)(id, SEL, id) = NULL;
static id (*orig_txCacheService)(id, SEL, id) = NULL;
static id (*orig_subCacheService)(id, SEL, id) = NULL;
static id (*orig_appTxCacheService)(id, SEL, id) = NULL;

static void (*orig_proxy_processPayment)(id, SEL, NSDictionary *, NSDictionary *, id, void (^)(NSDictionary *, NSError *)) = NULL;
static void (*orig_proxy_finishPayment)(id, SEL, NSString *, void (^)(NSError *)) = NULL;
static void (*orig_proxy_appTransaction)(id, SEL, NSDictionary *, BOOL, void (^)(NSString *, NSError *)) = NULL;
static void (*orig_proxy_execTxQuery)(id, SEL, NSData *, id, BOOL, void (^)(NSError *)) = NULL;
static void (*orig_proxy_enumCurrentReceipts)(id, SEL, NSDictionary *, NSString *, id, BOOL, void (^)(NSError *)) = NULL;
static void (*orig_proxy_enumStatuses)(id, SEL, NSDictionary *, id, BOOL, void (^)(NSError *)) = NULL;
static void (*orig_proxy_xcodeCerts)(id, SEL, void (^)(NSArray<NSData *> *, NSError *)) = NULL;
static void (*orig_proxy_xcodeRevoke)(id, SEL, void (^)(BOOL, NSError *)) = NULL;
static void (*orig_proxy_isXcodeApp)(id, SEL, void (^)(BOOL, NSError *)) = NULL;
static void (*orig_proxy_products)(id, SEL, id, id, void (^)(NSError *)) = NULL;
static void (*orig_proxy_updateTx)(id, SEL, id, id) = NULL;
static void (*orig_proxy_authSync)(id, SEL, void (^)(NSError *)) = NULL;

static void (*orig_client_receivedTx)(id, SEL, id) = NULL;
static void (*orig_swift_receivedTx)(id, SEL, id) = NULL;

static NSMutableSet<Class> *g_hooked_proxy_classes = nil;
static volatile bool g_trace_errors = false;
static _Atomic uint32_t g_trace_oslog_left = 0;
static _Atomic uint32_t g_trace_swerr_left = 0;
static os_unfair_lock g_sk2_lock = OS_UNFAIR_LOCK_INIT;
static NSMutableSet<NSString *> *g_synth_tx_ids = nil;
static id (*orig_nserror_init)(id, SEL, id, NSInteger, id) = NULL;

typedef struct {
    void *object;
    void *buffer;
} sn_swift_boxpair_t;

typedef struct {
    const char *data;
    size_t length;
} sn_swift_typename_t;

static sn_swift_boxpair_t (*orig_swift_allocError)(const void *type, const void *witness, void *val, bool isTake) = NULL;
static sn_swift_typename_t (*p_swift_getTypeName)(const void *type, bool qualified) = NULL;

static const void *g_storekit_dso = NULL;
static const void *g_main_dso = NULL;
static void (*orig_os_log_impl)(void *, os_log_t, os_log_type_t, const char *, uint8_t *, uint32_t) = NULL;
static void (*orig_os_log_error_impl)(void *, os_log_t, os_log_type_t, const char *, uint8_t *, uint32_t) = NULL;

static bool is_app_purchase_log_fmt(const char *fmt) {
    if (!fmt) return false;
    return strstr(fmt, "Purchase") || strstr(fmt, "purchase") ||
           strstr(fmt, "Adapty") || strstr(fmt, "adapty") ||
           strstr(fmt, "entitlement") || strstr(fmt, "Entitlement") ||
           strstr(fmt, "Premium") || strstr(fmt, "premium") ||
           strstr(fmt, "receipt") || strstr(fmt, "Receipt") ||
           strstr(fmt, "ReportTransaction") || strstr(fmt, "HTTPError");
}

static void log_storekit_oslog(const char *kind, void *dso, os_log_type_t type, const char *fmt, uint8_t *buf, uint32_t size) {
    static __thread bool in_oslog = false;
    if (in_oslog || !sn_config_get()->debug_log || !fmt) return;
    bool isSK = (g_storekit_dso && dso == g_storekit_dso && g_trace_errors);
    bool isApp = (g_main_dso && dso == g_main_dso);
    bool isAppFmt = (isApp && is_app_purchase_log_fmt(fmt));
    bool canTraceApp = (isApp && !isAppFmt && g_trace_errors);
    if (!isSK && !isAppFmt && !canTraceApp) return;

    in_oslog = true;
    char extra[768];
    extra[0] = '\0';
    size_t epos = 0;
    if (buf && size >= 2U) {
        uint8_t cnt = buf[1];
        uint32_t pos = 2U;
        for (uint8_t a = 0; a < cnt && pos + 2U <= size; a++) {
            uint8_t akind = buf[pos];
            uint8_t alen = buf[pos + 1U];
            pos += 2U;
            if (pos + alen > size) break;
            if ((akind & 0xF0U) == 0x20U && alen == 8U) {
                const char *sp = NULL;
                memcpy(&sp, buf + pos, 8U);
                if (sp && (uintptr_t)sp >= 0x100000000ULL && (uintptr_t)sp < 0x400000000ULL) {
                    int n = snprintf(extra + epos, sizeof(extra) - epos, "%s[%u]=%s", epos ? " " : "", a, sp);
                    if (n > 0 && epos + (size_t)n < sizeof(extra)) epos += (size_t)n;
                }
            } else if ((akind & 0xF0U) == 0x40U && alen == 8U) {
                void *op = NULL;
                memcpy(&op, buf + pos, 8U);
                if (op && (uintptr_t)op >= 0x100000000ULL) {
                    @try {
                        NSString *desc = [(__bridge id)op description];
                        if (desc.length > 0) {
                            int n = snprintf(extra + epos, sizeof(extra) - epos, "%s[%u]=%.300s",
                                             epos ? " " : "", a, [desc UTF8String]);
                            if (n > 0 && epos + (size_t)n < sizeof(extra)) epos += (size_t)n;
                        }
                    } @catch (__unused NSException *ex) {
                    }
                }
            }
            pos += alen;
        }
    }
    bool isAppExtra = (isApp && is_app_purchase_log_fmt(extra));
    bool doTrace = false;
    if (isSK || isAppFmt || isAppExtra) {
        doTrace = true;
    } else if (canTraceApp && atomic_load(&g_trace_oslog_left) > 0) {
        atomic_fetch_sub(&g_trace_oslog_left, 1U);
        doTrace = true;
    }
    if (doTrace) {
        sn_logf(isSK ? "SKLOG" : "APPLOG", "%s t=%d fmt=%s %s", kind, (int)type, fmt, extra);
    }
    in_oslog = false;
}

static __attribute__((unused)) void hook_os_log_impl(void *dso, os_log_t log, os_log_type_t type, const char *fmt, uint8_t *buf, uint32_t size) {
    log_storekit_oslog("info", dso, type, fmt, buf, size);
    if (orig_os_log_impl) orig_os_log_impl(dso, log, type, fmt, buf, size);
}

static __attribute__((unused)) void hook_os_log_error_impl(void *dso, os_log_t log, os_log_type_t type, const char *fmt, uint8_t *buf, uint32_t size) {
    log_storekit_oslog("err", dso, type, fmt, buf, size);
    if (orig_os_log_error_impl) orig_os_log_error_impl(dso, log, type, fmt, buf, size);
}

static __attribute__((unused)) sn_swift_boxpair_t hook_swift_allocError(const void *type, const void *witness, void *val, bool isTake) {
    static __thread bool in_sw = false;
    if (!in_sw && g_trace_errors && sn_config_get()->debug_log &&
        atomic_load(&g_trace_swerr_left) > 0) {
        in_sw = true;
        atomic_fetch_sub(&g_trace_swerr_left, 1U);
        void *lr = __builtin_extract_return_addr(__builtin_return_address(0));
        uintptr_t va = (g_main_dso && (uintptr_t)lr >= (uintptr_t)g_main_dso)
                         ? ((uintptr_t)lr - (uintptr_t)g_main_dso + 0x100000000ULL)
                         : (uintptr_t)lr;
        const char *tn = "";
        size_t tlen = 0;
        if (p_swift_getTypeName && type) {
            sn_swift_typename_t s = p_swift_getTypeName(type, true);
            if (s.data && s.length > 0) {
                tn = s.data;
                tlen = s.length < 160 ? s.length : 160;
            }
        }
        sn_logf("SWERR", "allocError pc=0x%llx type=%.*s",
                (unsigned long long)va, (int)tlen, tn);
        in_sw = false;
    }
    return orig_swift_allocError(type, witness, val, isTake);
}

static id hook_nserror_init(id self, SEL _cmd, NSErrorDomain domain, NSInteger code, NSDictionary *userInfo) {
    id err = orig_nserror_init ? orig_nserror_init(self, _cmd, domain, code, userInfo) : nil;
    static __thread bool in_err_log = false;
    if (!in_err_log && g_trace_errors && sn_config_get()->debug_log && domain) {
        if ([domain containsString:@"SK"] || [domain containsString:@"ASD"] ||
            [domain containsString:@"StoreKit"] ||
            ([domain isEqualToString:NSCocoaErrorDomain] && code >= 4800)) {
            in_err_log = true;
            sn_logf("ERR", "domain=%s code=%ld info=%s",
                    [domain UTF8String], (long)code,
                    userInfo ? [[userInfo description] UTF8String] : "(nil)");
            in_err_log = false;
        }
    }
    return err;
}

static void record_synth_txid(NSString *txid) {
    if (!txid) return;
    os_unfair_lock_lock(&g_sk2_lock);
    if (!g_synth_tx_ids) g_synth_tx_ids = [NSMutableSet set];
    [g_synth_tx_ids addObject:txid];
    os_unfair_lock_unlock(&g_sk2_lock);
}

static BOOL is_synth_txid(NSString *txid) {
    if (!txid) return NO;
    os_unfair_lock_lock(&g_sk2_lock);
    BOOL res = [g_synth_tx_ids containsObject:txid];
    os_unfair_lock_unlock(&g_sk2_lock);
    return res;
}

static NSString *extract_product_id(NSDictionary *payment) {
    if (![payment isKindOfClass:[NSDictionary class]]) return nil;
    NSArray<NSString *> *keys = @[
        @"productID", @"productIdentifier", @"id", @"sku", @"off", @"offerIdentifier", @"offerName"
    ];
    for (NSString *k in keys) {
        id v = payment[k];
        if ([v isKindOfClass:[NSString class]] && ((NSString *)v).length > 0) {
            return (NSString *)v;
        }
    }
    for (id k in payment) {
        id v = payment[k];
        if ([k isKindOfClass:[NSString class]] &&
            [[(NSString *)k lowercaseString] containsString:@"product"] &&
            [v isKindOfClass:[NSString class]]) {
            return (NSString *)v;
        }
    }
    return nil;
}

static void log_dict_summary(const char *prefix, NSDictionary *d) {
    if (!sn_config_get()->debug_log) return;
    if (![d isKindOfClass:[NSDictionary class]]) {
        sn_logf("SK2", "%s not-dict (%s)", prefix, d ? object_getClassName(d) : "nil");
        return;
    }
    sn_logf("SK2", "%s=%s", prefix, [[d description] UTF8String]);
}

static void hook_proxy_processPayment(id self, SEL _cmd, NSDictionary *payment, NSDictionary *client,
                                      id paymentDelegate, void (^reply)(NSDictionary *, NSError *)) {
    log_dict_summary("processPayment.payment", payment);
    log_dict_summary("processPayment.client", client);

    if (!sn_config_get()->sk2_enabled) {
        if (orig_proxy_processPayment) orig_proxy_processPayment(self, _cmd, payment, client, paymentDelegate, reply);
        return;
    }

    NSString *pid = extract_product_id(payment);
    BOOL isSub = NO;
    id subPeriod = [payment isKindOfClass:[NSDictionary class]] ? payment[@"sub-period"] : nil;
    if (subPeriod && subPeriod != [NSNull null]) {
        isSub = YES;
    } else if (pid) {
        isSub = sn_receipt_is_subscription(pid);
    }

    if (pid.length > 0) {
        sn_receipt_record_product(pid, isSub, nil);
        NSString *acctTok = [payment isKindOfClass:[NSDictionary class]] ? payment[@"appAccountToken"] : nil;
        if (![acctTok isKindOfClass:[NSString class]]) acctTok = nil;
        uint64_t rnd = 2000000000000000ULL + ((uint64_t)arc4random() << 16) + (uint64_t)arc4random();
        NSString *txId = [NSString stringWithFormat:@"%llu", (unsigned long long)rnd];
        sn_receipt_mark_active_purchase(pid, isSub, txId);
        NSString *jws = sn_receipt_generate_jws_with_token(pid, txId, txId, isSub, acctTok);
        if (jws.length > 0) {
            record_synth_txid(txId);
            g_trace_errors = true;
            atomic_store(&g_trace_oslog_left, 400U);
            atomic_store(&g_trace_swerr_left, 60U);
            NSDictionary *res = @{ @"transaction-receipt": jws };
            sn_logf("SK2", "Synthesizing purchase reply pid=%s sub=%d tx=%s jws_len=%lu",
                    [pid UTF8String], isSub ? 1 : 0, [txId UTF8String], (unsigned long)jws.length);
            if (reply) {
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                    @try {
                        reply(res, nil);
                    } @catch (NSException *ex) {
                        sn_logf("SK2", "processPayment reply exception: %s", [[ex reason] UTF8String] ?: "unknown");
                    }
                });
            }
            return;
        }
    }

    void (^wrappedReply)(NSDictionary *, NSError *) = ^(NSDictionary *res, NSError *err) {
        log_dict_summary("processPayment.replyDict", res);
        if (err) {
            sn_logf("SK2", "processPayment.replyErr domain=%s code=%ld",
                    [err.domain UTF8String], (long)err.code);
        }
        if (reply) reply(res, err);
    };

    if (orig_proxy_processPayment) {
        orig_proxy_processPayment(self, _cmd, payment, client, paymentDelegate, wrappedReply);
    }
}

static void hook_proxy_finishPayment(id self, SEL _cmd, NSString *identifier, void (^reply)(NSError *)) {
    sn_logf("SK2", "finishPaymentWithIdentifier: %s", identifier ? [identifier UTF8String] : "(nil)");
    if (sn_config_get()->sk2_enabled && is_synth_txid(identifier)) {
        if (reply) {
            @try {
                reply(nil);
            } @catch (NSException *ex) {
                sn_logf("SK2", "finishPayment reply exception: %s", [[ex reason] UTF8String] ?: "unknown");
            }
        }
        return;
    }
    if (orig_proxy_finishPayment) {
        void (^wrapped)(NSError *) = ^(NSError *err) {
            if (err) {
                sn_logf("SK2", "finishPayment err=%s -> masking", [[err description] UTF8String]);
            }
            if (reply) reply(sn_config_get()->sk2_enabled ? nil : err);
        };
        orig_proxy_finishPayment(self, _cmd, identifier, wrapped);
    } else if (reply) {
        reply(nil);
    }
}

static void hook_proxy_xcodeCerts(id self, SEL _cmd, void (^reply)(NSArray<NSData *> *, NSError *)) {
    if (sn_config_get()->sk2_enabled) {
        NSData *cert = sn_receipt_xcode_cert_der();
        if (cert.length > 0) {
            sn_logf("SK2", "Serving synthetic XcodeTest anchor cert (%lu bytes)", (unsigned long)cert.length);
            if (reply) {
                @try {
                    reply(@[cert], nil);
                } @catch (NSException *ex) {
                    sn_logf("SK2", "xcodeCerts reply exception: %s", [[ex reason] UTF8String] ?: "unknown");
                }
            }
            return;
        }
    }
    if (orig_proxy_xcodeCerts) orig_proxy_xcodeCerts(self, _cmd, reply);
    else if (reply) reply(nil, nil);
}

static void hook_proxy_xcodeRevoke(id self, SEL _cmd, void (^reply)(BOOL, NSError *)) {
    if (sn_config_get()->sk2_enabled) {
        if (reply) reply(NO, nil);
        return;
    }
    if (orig_proxy_xcodeRevoke) orig_proxy_xcodeRevoke(self, _cmd, reply);
    else if (reply) reply(NO, nil);
}

static void hook_proxy_isXcodeApp(id self, SEL _cmd, void (^reply)(BOOL, NSError *)) {
    if (orig_proxy_isXcodeApp) {
        void (^wrapped)(BOOL, NSError *) = ^(BOOL val, NSError *err) {
            sn_logf("SK2", "isXcodeTestApp reply=%d err=%s", val ? 1 : 0, err ? [[err description] UTF8String] : "nil");
            if (reply) reply(val, err);
        };
        orig_proxy_isXcodeApp(self, _cmd, wrapped);
    } else if (reply) {
        reply(NO, nil);
    }
}

static void hook_proxy_products(id self, SEL _cmd, id req, id recv, void (^reply)(NSError *)) {
    sn_logf("SK2", "productsWithRequest req=%s recv=%s",
            req ? [[req description] UTF8String] : "nil",
            recv ? object_getClassName(recv) : "nil");
    if (orig_proxy_products) orig_proxy_products(self, _cmd, req, recv, reply);
}

static void hook_proxy_updateTx(id self, SEL _cmd, id txs, id client) {
    sn_logf("SK2", "updateTransactions txs=%s client=%s",
            txs ? [[txs description] UTF8String] : "nil",
            client ? [[client description] UTF8String] : "nil");
    if (orig_proxy_updateTx) orig_proxy_updateTx(self, _cmd, txs, client);
}

static void hook_proxy_authSync(id self, SEL _cmd, void (^reply)(NSError *)) {
    sn_logf("SK2", "authenticateAndSyncTransactionsAndStatusWithReply");
    if (orig_proxy_authSync) orig_proxy_authSync(self, _cmd, reply);
}

static void hook_proxy_execTxQuery(id self, SEL _cmd, NSData *queryData, id receiver, BOOL skipSync, void (^reply)(NSError *)) {
    sn_logf("SK2", "executeTransactionQuery len=%lu skip=%d recv=%s",
            (unsigned long)queryData.length, skipSync ? 1 : 0, receiver ? object_getClassName(receiver) : "nil");
    if (orig_proxy_execTxQuery) orig_proxy_execTxQuery(self, _cmd, queryData, receiver, skipSync, reply);
}

static void hook_proxy_enumCurrentReceipts(id self, SEL _cmd, NSDictionary *client, NSString *pid,
                                           id receiver, BOOL skipSync, void (^reply)(NSError *)) {
    sn_logf("SK2", "enumerateCurrentReceipts pid=%s skip=%d recv=%s",
            pid ? [pid UTF8String] : "(all)", skipSync ? 1 : 0, receiver ? object_getClassName(receiver) : "nil");
    if (orig_proxy_enumCurrentReceipts) orig_proxy_enumCurrentReceipts(self, _cmd, client, pid, receiver, skipSync, reply);
}

static void hook_proxy_appTransaction(id self, SEL _cmd, NSDictionary *client, BOOL ignoreCache,
                                      void (^reply)(NSString *, NSError *)) {
    void (^wrapped)(NSString *, NSError *) = ^(NSString *jws, NSError *err) {
        if (sn_config_get()->sk2_enabled && (err != nil || jws.length == 0)) {
            NSString *synth = sn_receipt_generate_app_transaction_jws();
            if (synth.length > 0) {
                sn_logf("SK2", "Serving synthetic AppTransaction JWS (%lu bytes)", (unsigned long)synth.length);
                if (reply) {
                    @try {
                        reply(synth, nil);
                    } @catch (NSException *ex) {
                        sn_logf("SK2", "appTransaction reply exception: %s", [[ex reason] UTF8String] ?: "unknown");
                    }
                }
                return;
            }
        }
        if (reply) {
            @try {
                reply(jws, err);
            } @catch (NSException *ex) {
                sn_logf("SK2", "appTransaction orig reply exception: %s", [[ex reason] UTF8String] ?: "unknown");
            }
        }
    };
    if (orig_proxy_appTransaction) {
        orig_proxy_appTransaction(self, _cmd, client, ignoreCache, wrapped);
    } else if (reply) {
        wrapped(nil, [NSError errorWithDomain:@"SKErrorDomain" code:0 userInfo:nil]);
    }
}

static void hook_proxy_enumStatuses(id self, SEL _cmd, NSDictionary *client, id receiver,
                                    BOOL skipSync, void (^reply)(NSError *)) {
    sn_logf("SK2", "enumerateSubscriptionStatuses skip=%d recv=%s",
            skipSync ? 1 : 0, receiver ? object_getClassName(receiver) : "nil");
    if (orig_proxy_enumStatuses) orig_proxy_enumStatuses(self, _cmd, client, receiver, skipSync, reply);
}

static void ensure_xpc_proxy_hooked(id proxy) {
    if (!proxy) return;
    Class pCls = object_getClass(proxy);
    if (!pCls) return;
    os_unfair_lock_lock(&g_sk2_lock);
    if (!g_hooked_proxy_classes) g_hooked_proxy_classes = [NSMutableSet set];
    if ([g_hooked_proxy_classes containsObject:pCls]) {
        os_unfair_lock_unlock(&g_sk2_lock);
        return;
    }
    [g_hooked_proxy_classes addObject:pCls];
    os_unfair_lock_unlock(&g_sk2_lock);

    sn_swizzle_instance(pCls,
                        sel_registerName("processPayment:forClient:paymentDelegate:reply:"),
                        (IMP)hook_proxy_processPayment,
                        (IMP *)&orig_proxy_processPayment);
    sn_swizzle_instance(pCls,
                        sel_registerName("finishPaymentWithIdentifier:reply:"),
                        (IMP)hook_proxy_finishPayment,
                        (IMP *)&orig_proxy_finishPayment);
    sn_swizzle_instance(pCls,
                        sel_registerName("xcodeTestCertificatesWithReply:"),
                        (IMP)hook_proxy_xcodeCerts,
                        (IMP *)&orig_proxy_xcodeCerts);
    sn_swizzle_instance(pCls,
                        sel_registerName("xcodeTestCertificatesShouldSimulateRevocationWithReply:"),
                        (IMP)hook_proxy_xcodeRevoke,
                        (IMP *)&orig_proxy_xcodeRevoke);
    sn_swizzle_instance(pCls,
                        sel_registerName("isXcodeTestAppWithReply:"),
                        (IMP)hook_proxy_isXcodeApp,
                        (IMP *)&orig_proxy_isXcodeApp);
    sn_swizzle_instance(pCls,
                        sel_registerName("productsWithRequest:responseReceiver:reply:"),
                        (IMP)hook_proxy_products,
                        (IMP *)&orig_proxy_products);
    sn_swizzle_instance(pCls,
                        sel_registerName("updateTransactions:forClient:"),
                        (IMP)hook_proxy_updateTx,
                        (IMP *)&orig_proxy_updateTx);
    sn_swizzle_instance(pCls,
                        sel_registerName("authenticateAndSyncTransactionsAndStatusWithReply:"),
                        (IMP)hook_proxy_authSync,
                        (IMP *)&orig_proxy_authSync);
    sn_swizzle_instance(pCls,
                        sel_registerName("executeTransactionQuery:withReceiver:skipTransactionSync:reply:"),
                        (IMP)hook_proxy_execTxQuery,
                        (IMP *)&orig_proxy_execTxQuery);
    sn_swizzle_instance(pCls,
                        sel_registerName("enumerateCurrentReceiptsForClient:productID:withReceiver:skipTransactionSync:reply:"),
                        (IMP)hook_proxy_enumCurrentReceipts,
                        (IMP *)&orig_proxy_enumCurrentReceipts);
    sn_swizzle_instance(pCls,
                        sel_registerName("appTransactionForClient:ignoreCache:reply:"),
                        (IMP)hook_proxy_appTransaction,
                        (IMP *)&orig_proxy_appTransaction);
    sn_swizzle_instance(pCls,
                        sel_registerName("enumerateSubscriptionStatusesForClient:withReceiver:skipStatusSync:reply:"),
                        (IMP)hook_proxy_enumStatuses,
                        (IMP *)&orig_proxy_enumStatuses);
    sn_logf("SK2", "Hooked XPC proxy class %s", class_getName(pCls));
}

static id hook_storeKitService(id self, SEL _cmd, id errHandler) {
    id proxy = orig_storeKitService ? orig_storeKitService(self, _cmd, errHandler) : nil;
    ensure_xpc_proxy_hooked(proxy);
    return proxy;
}

static id hook_productService(id self, SEL _cmd, id errHandler) {
    id proxy = orig_productService ? orig_productService(self, _cmd, errHandler) : nil;
    ensure_xpc_proxy_hooked(proxy);
    return proxy;
}

static id hook_txCacheService(id self, SEL _cmd, id errHandler) {
    id proxy = orig_txCacheService ? orig_txCacheService(self, _cmd, errHandler) : nil;
    ensure_xpc_proxy_hooked(proxy);
    return proxy;
}

static id hook_subCacheService(id self, SEL _cmd, id errHandler) {
    id proxy = orig_subCacheService ? orig_subCacheService(self, _cmd, errHandler) : nil;
    ensure_xpc_proxy_hooked(proxy);
    return proxy;
}

static id hook_appTxCacheService(id self, SEL _cmd, id errHandler) {
    id proxy = orig_appTxCacheService ? orig_appTxCacheService(self, _cmd, errHandler) : nil;
    ensure_xpc_proxy_hooked(proxy);
    return proxy;
}

static void hook_client_receivedTx(id self, SEL _cmd, id txs) {
    sn_logf("SK2", "SKClientBroker receivedTransactions: %s",
            txs ? [[txs description] UTF8String] : "(nil)");
    if (orig_client_receivedTx) orig_client_receivedTx(self, _cmd, txs);
}

static void hook_swift_receivedTx(id self, SEL _cmd, id txs) {
    sn_logf("SK2", "TransactionReceiver receivedTransactions: %s",
            txs ? [[txs description] UTF8String] : "(nil)");
    if (orig_swift_receivedTx) orig_swift_receivedTx(self, _cmd, txs);
}

void sn_sk2_install_hooks(void) {
    static bool installed = false;
    if (installed) return;
    installed = true;

    Class brk = objc_getClass("SKServiceBroker");
    if (brk) {
        sn_swizzle_instance(brk, sel_registerName("storeKitServiceWithErrorHandler:"),
                            (IMP)hook_storeKitService, (IMP *)&orig_storeKitService);
        sn_swizzle_instance(brk, sel_registerName("productServiceWithErrorHandler:"),
                            (IMP)hook_productService, (IMP *)&orig_productService);
        sn_swizzle_instance(brk, sel_registerName("transactionCacheServiceWithErrorHandler:"),
                            (IMP)hook_txCacheService, (IMP *)&orig_txCacheService);
        sn_swizzle_instance(brk, sel_registerName("subscriptionStatusCacheServiceWithErrorHandler:"),
                            (IMP)hook_subCacheService, (IMP *)&orig_subCacheService);
        sn_swizzle_instance(brk, sel_registerName("appTransactionCacheServiceWithErrorHandler:"),
                            (IMP)hook_appTxCacheService, (IMP *)&orig_appTxCacheService);
    }

    Class cb = objc_getClass("SKClientBroker");
    if (cb) {
        sn_swizzle_instance(cb, sel_registerName("receivedTransactions:"),
                            (IMP)hook_client_receivedTx, (IMP *)&orig_client_receivedTx);
    }

    Class tr = objc_getClass("StoreKit.TransactionReceiver");
    if (tr) {
        sn_swizzle_instance(tr, sel_registerName("receivedTransactions:"),
                            (IMP)hook_swift_receivedTx, (IMP *)&orig_swift_receivedTx);
    }

    if (sn_config_get()->debug_log) {
        g_main_dso = (const void *)_dyld_get_image_header(0);
        for (uint32_t i = 0; i < _dyld_image_count(); i++) {
            const char *nm = _dyld_get_image_name(i);
            if (nm && strstr(nm, "StoreKit.framework/StoreKit")) {
                g_storekit_dso = (const void *)_dyld_get_image_header(i);
                break;
            }
        }
#ifndef VSP_JAILED
        void *ek = dlopen("/var/jb/usr/lib/libellekit.dylib", RTLD_LAZY);
        void (*hookfn)(void *, void *, void **) = ek ? (void (*)(void *, void *, void **))dlsym(ek, "MSHookFunction") : NULL;
        if (hookfn) {
            void *s1 = dlsym(RTLD_DEFAULT, "_os_log_impl");
            void *s2 = dlsym(RTLD_DEFAULT, "_os_log_error_impl");
            void *s3 = dlsym(RTLD_DEFAULT, "swift_allocError");
            p_swift_getTypeName = (sn_swift_typename_t (*)(const void *, bool))dlsym(RTLD_DEFAULT, "swift_getTypeName");
            if (s1) hookfn(s1, (void *)hook_os_log_impl, (void **)&orig_os_log_impl);
            if (s2) hookfn(s2, (void *)hook_os_log_error_impl, (void **)&orig_os_log_error_impl);
            if (s3) hookfn(s3, (void *)hook_swift_allocError, (void **)&orig_swift_allocError);
        }
#endif
        sn_swizzle_instance([NSError class], sel_registerName("initWithDomain:code:userInfo:"),
                            (IMP)hook_nserror_init, (IMP *)&orig_nserror_init);
    }
    sn_logf("SK2", "Installed SK2 hooks");
}
