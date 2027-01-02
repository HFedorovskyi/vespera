#import "sn_sk1.h"
#import "sn_config.h"
#import "sn_receipt.h"

#import <StoreKit/StoreKit.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/lock.h>

static os_unfair_lock g_sk1_lock = OS_UNFAIR_LOCK_INIT;
static NSHashTable<id<SKPaymentTransactionObserver>> *g_observers = nil;
static NSMutableArray<SKPaymentTransaction *> *g_synth_txs = nil;
static NSMutableSet<NSString *> *g_synth_tx_ids = nil;

static BOOL (*orig_canMakePayments)(id, SEL) = NULL;
static void (*orig_addTransactionObserver)(id, SEL, id<SKPaymentTransactionObserver>) = NULL;
static void (*orig_removeTransactionObserver)(id, SEL, id<SKPaymentTransactionObserver>) = NULL;
static void (*orig_addPayment)(id, SEL, SKPayment *) = NULL;
static void (*orig_finishTransaction)(id, SEL, SKPaymentTransaction *) = NULL;
static void (*orig_restoreTransactions)(id, SEL) = NULL;
static void (*orig_restoreTransactionsUser)(id, SEL, NSString *) = NULL;
static NSArray<SKPaymentTransaction *> *(*orig_queueTransactions)(id, SEL) = NULL;

static SKPaymentTransactionState (*orig_txState)(id, SEL) = NULL;
static NSError *(*orig_txError)(id, SEL) = NULL;
static NSString *(*orig_txIdentifier)(id, SEL) = NULL;
static NSDate *(*orig_txDate)(id, SEL) = NULL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static NSData *(*orig_txReceipt)(id, SEL) = NULL;
#pragma clang diagnostic pop

static NSDecimalNumber *(*orig_productPrice)(id, SEL) = NULL;
static void (*orig_reqSetDelegate)(id, SEL, id<SKProductsRequestDelegate>) = NULL;

static void record_observer(id<SKPaymentTransactionObserver> obs) {
    if (!obs) return;
    os_unfair_lock_lock(&g_sk1_lock);
    if (!g_observers) {
        g_observers = [NSHashTable weakObjectsHashTable];
    }
    [g_observers addObject:obs];
    os_unfair_lock_unlock(&g_sk1_lock);
}

static NSArray<id<SKPaymentTransactionObserver>> *snapshot_observers(void) {
    os_unfair_lock_lock(&g_sk1_lock);
    NSArray<id<SKPaymentTransactionObserver>> *all = g_observers ? [g_observers allObjects] : @[];
    os_unfair_lock_unlock(&g_sk1_lock);
    return all;
}

static BOOL is_synth_tx(SKPaymentTransaction *tx) {
    if (!tx) return NO;
    os_unfair_lock_lock(&g_sk1_lock);
    BOOL yes = (g_synth_txs && [g_synth_txs containsObject:tx]);
    os_unfair_lock_unlock(&g_sk1_lock);
    return yes;
}

static SKPaymentTransaction *build_synth_tx(SKPayment *payment, SKPaymentTransactionState state) {
    if (!payment) return nil;
    NSString *pid = payment.productIdentifier ?: @"";
    BOOL isSub = sn_receipt_is_subscription(pid);
    sn_receipt_record_product(pid, isSub, nil);

    SKPaymentTransaction *tx = nil;
    SEL initSel = sel_registerName("initWithPayment:");
    if ([SKPaymentTransaction instancesRespondToSelector:initSel]) {
        tx = ((id (*)(id, SEL, id))objc_msgSend)([SKPaymentTransaction alloc], initSel, payment);
    }
    if (!tx) {
        tx = [[SKPaymentTransaction alloc] init];
        [tx setValue:payment forKey:@"payment"];
    }

    uint64_t rnd = 2000000000000000ULL + ((uint64_t)arc4random() << 16) + (uint64_t)arc4random();
    NSString *txId = [NSString stringWithFormat:@"%llu", (unsigned long long)rnd];
    if (state == SKPaymentTransactionStatePurchased || state == SKPaymentTransactionStateRestored) {
        sn_receipt_mark_active_purchase(pid, isSub, txId);
    }
    NSDate *now = [NSDate date];
    NSData *rcpt = sn_config_get()->receipts_enabled ? sn_receipt_generate_pkcs7(pid) : nil;

    SEL setTxId = sel_registerName("_setTransactionIdentifier:");
    if ([tx respondsToSelector:setTxId]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tx, setTxId, txId);
    }
    SEL setTmpId = sel_registerName("_setTemporaryIdentifier:");
    if ([tx respondsToSelector:setTmpId]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tx, setTmpId, txId);
    }
    SEL setDate = sel_registerName("_setTransactionDate:");
    if ([tx respondsToSelector:setDate]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tx, setDate, now);
    }
    SEL setRcpt = sel_registerName("_setTransactionReceipt:");
    if (rcpt && [tx respondsToSelector:setRcpt]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tx, setRcpt, rcpt);
    }
    SEL setErr = sel_registerName("_setError:");
    if ([tx respondsToSelector:setErr]) {
        ((void (*)(id, SEL, id))objc_msgSend)(tx, setErr, nil);
    }
    SEL setState = sel_registerName("_setTransactionState:");
    if ([tx respondsToSelector:setState]) {
        ((void (*)(id, SEL, NSInteger))objc_msgSend)(tx, setState, (NSInteger)state);
    }

    os_unfair_lock_lock(&g_sk1_lock);
    if (!g_synth_txs) g_synth_txs = [NSMutableArray array];
    if (!g_synth_tx_ids) g_synth_tx_ids = [NSMutableSet set];
    [g_synth_txs addObject:tx];
    [g_synth_tx_ids addObject:txId];
    os_unfair_lock_unlock(&g_sk1_lock);

    if (sn_config_get()->receipts_enabled) {
        (void)sn_receipt_ensure_file_url(pid);
    }
    return tx;
}

static BOOL hook_canMakePayments(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return YES;
}

static void hook_addTransactionObserver(id self, SEL _cmd, id<SKPaymentTransactionObserver> observer) {
    record_observer(observer);
    sn_logf("SK1", "addTransactionObserver: %s", observer ? object_getClassName(observer) : "(nil)");
    if (orig_addTransactionObserver) orig_addTransactionObserver(self, _cmd, observer);
}

static void hook_removeTransactionObserver(id self, SEL _cmd, id<SKPaymentTransactionObserver> observer) {
    if (observer) {
        os_unfair_lock_lock(&g_sk1_lock);
        [g_observers removeObject:observer];
        os_unfair_lock_unlock(&g_sk1_lock);
    }
    if (orig_removeTransactionObserver) orig_removeTransactionObserver(self, _cmd, observer);
}

static void dispatch_updated_transactions(SKPaymentQueue *queue, NSArray<SKPaymentTransaction *> *txs) {
    if (txs.count == 0) return;
    NSArray<id<SKPaymentTransactionObserver>> *obsList = snapshot_observers();
    for (id<SKPaymentTransactionObserver> obs in obsList) {
        if ([obs respondsToSelector:@selector(paymentQueue:updatedTransactions:)]) {
            sn_logf("SK1", "Delivering %lu synth tx(s) to %s",
                    (unsigned long)txs.count, object_getClassName(obs));
            @try {
                [obs paymentQueue:queue updatedTransactions:txs];
            } @catch (NSException *ex) {
                sn_logf("SK1", "updatedTransactions exception in %s: %s",
                        object_getClassName(obs), [[ex reason] UTF8String] ?: "unknown");
            }
        }
    }
}

static void hook_addPayment(id self, SEL _cmd, SKPayment *payment) {
    if (!sn_config_get()->sk1_enabled || !payment) {
        if (orig_addPayment) orig_addPayment(self, _cmd, payment);
        return;
    }

    NSString *pid = payment.productIdentifier ?: @"(null)";
    sn_logf("SK1", "addPayment: product=%s qty=%ld", [pid UTF8String], (long)payment.quantity);

    SKPaymentTransaction *tx = build_synth_tx(payment, SKPaymentTransactionStatePurchased);
    if (!tx) {
        if (orig_addPayment) orig_addPayment(self, _cmd, payment);
        return;
    }

    SKPaymentQueue *q = (SKPaymentQueue *)self;
    dispatch_async(dispatch_get_main_queue(), ^{
        dispatch_updated_transactions(q, @[tx]);
    });
}

static void hook_finishTransaction(id self, SEL _cmd, SKPaymentTransaction *transaction) {
    if (is_synth_tx(transaction)) {
        sn_logf("SK1", "finishTransaction: product=%s",
                [transaction.payment.productIdentifier ?: @"" UTF8String]);
        os_unfair_lock_lock(&g_sk1_lock);
        [g_synth_txs removeObject:transaction];
        os_unfair_lock_unlock(&g_sk1_lock);
        return;
    }
    if (orig_finishTransaction) orig_finishTransaction(self, _cmd, transaction);
}

static void perform_restore(SKPaymentQueue *q) {
    NSArray<NSString *> *prods = sn_receipt_known_products();
    sn_logf("SK1", "restoreCompletedTransactions: known=%lu", (unsigned long)prods.count);
    NSMutableArray<SKPaymentTransaction *> *txs = [NSMutableArray arrayWithCapacity:prods.count];
    for (NSString *pid in prods) {
        SKMutablePayment *pm = [[SKMutablePayment alloc] init];
        pm.productIdentifier = pid;
        pm.quantity = 1;
        SKPaymentTransaction *tx = build_synth_tx(pm, SKPaymentTransactionStateRestored);
        if (tx) [txs addObject:tx];
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        if (txs.count > 0) {
            dispatch_updated_transactions(q, txs);
        }
        NSArray<id<SKPaymentTransactionObserver>> *obsList = snapshot_observers();
        for (id<SKPaymentTransactionObserver> obs in obsList) {
            if ([obs respondsToSelector:@selector(paymentQueueRestoreCompletedTransactionsFinished:)]) {
                @try {
                    [obs paymentQueueRestoreCompletedTransactionsFinished:q];
                } @catch (NSException *ex) {
                    sn_logf("SK1", "restoreFinished exception in %s: %s",
                            object_getClassName(obs), [[ex reason] UTF8String] ?: "unknown");
                }
            }
        }
    });
}

static void hook_restoreTransactions(id self, SEL _cmd) {
    if (!sn_config_get()->sk1_enabled) {
        if (orig_restoreTransactions) orig_restoreTransactions(self, _cmd);
        return;
    }
    perform_restore((SKPaymentQueue *)self);
}

static void hook_restoreTransactionsUser(id self, SEL _cmd, NSString *username) {
    if (!sn_config_get()->sk1_enabled) {
        if (orig_restoreTransactionsUser) orig_restoreTransactionsUser(self, _cmd, username);
        return;
    }
    perform_restore((SKPaymentQueue *)self);
}

static NSArray<SKPaymentTransaction *> *hook_queueTransactions(id self, SEL _cmd) {
    NSArray<SKPaymentTransaction *> *orig = orig_queueTransactions ? orig_queueTransactions(self, _cmd) : @[];
    os_unfair_lock_lock(&g_sk1_lock);
    NSArray<SKPaymentTransaction *> *synth = g_synth_txs ? [g_synth_txs copy] : @[];
    os_unfair_lock_unlock(&g_sk1_lock);
    if (synth.count == 0) return orig;
    NSMutableArray *merged = [NSMutableArray arrayWithArray:orig ?: @[]];
    [merged addObjectsFromArray:synth];
    return merged;
}

static SKPaymentTransactionState hook_txState(id self, SEL _cmd) {
    if (is_synth_tx((SKPaymentTransaction *)self)) {
        return SKPaymentTransactionStatePurchased;
    }
    return orig_txState ? orig_txState(self, _cmd) : SKPaymentTransactionStateFailed;
}

static NSError *hook_txError(id self, SEL _cmd) {
    if (is_synth_tx((SKPaymentTransaction *)self)) {
        return nil;
    }
    return orig_txError ? orig_txError(self, _cmd) : nil;
}

static NSString *hook_txIdentifier(id self, SEL _cmd) {
    NSString *val = orig_txIdentifier ? orig_txIdentifier(self, _cmd) : nil;
    if ((!val || val.length == 0) && is_synth_tx((SKPaymentTransaction *)self)) {
        return @"2000000000000001";
    }
    return val;
}

static NSDate *hook_txDate(id self, SEL _cmd) {
    NSDate *val = orig_txDate ? orig_txDate(self, _cmd) : nil;
    if (!val && is_synth_tx((SKPaymentTransaction *)self)) {
        return [NSDate date];
    }
    return val;
}

static NSData *hook_txReceipt(id self, SEL _cmd) {
    if (sn_config_get()->receipts_enabled && is_synth_tx((SKPaymentTransaction *)self)) {
        SKPaymentTransaction *tx = (SKPaymentTransaction *)self;
        return sn_receipt_generate_pkcs7(tx.payment.productIdentifier);
    }
    return orig_txReceipt ? orig_txReceipt(self, _cmd) : nil;
}

static NSDecimalNumber *hook_productPrice(id self, SEL _cmd) {
    if (sn_config_get()->zero_price) {
        return [NSDecimalNumber zero];
    }
    return orig_productPrice ? orig_productPrice(self, _cmd) : [NSDecimalNumber zero];
}

/* Direct SKProductsRequestDelegate swizzling without wrapper proxy objects */
#define SN_MAX_PD_CLASSES 16
typedef struct {
    Class cls;
    IMP orig;
} sn_pd_rec_t;

static sn_pd_rec_t g_pd_recs[SN_MAX_PD_CLASSES];
static size_t g_pd_cnt = 0;
static os_unfair_lock g_pd_lock = OS_UNFAIR_LOCK_INIT;

static IMP lookup_orig_pd(id self) {
    Class c = object_getClass(self);
    os_unfair_lock_lock(&g_pd_lock);
    while (c) {
        for (size_t i = 0; i < g_pd_cnt; i++) {
            if (g_pd_recs[i].cls == c) {
                IMP res = g_pd_recs[i].orig;
                os_unfair_lock_unlock(&g_pd_lock);
                return res;
            }
        }
        c = class_getSuperclass(c);
    }
    os_unfair_lock_unlock(&g_pd_lock);
    return NULL;
}

static void hook_products_did_receive(id self, SEL _cmd, SKProductsRequest *request, SKProductsResponse *response) {
    for (SKProduct *p in response.products) {
        BOOL isSub = (p.subscriptionPeriod != nil);
        sn_receipt_record_product(p.productIdentifier, isSub, p.price);
        sn_logf("SK1", "Learned product=%s price=%s sub=%d",
                [p.productIdentifier UTF8String],
                [p.price.stringValue UTF8String],
                isSub ? 1 : 0);
    }

    SKProductsResponse *outResp = response;
    if (sn_config_get()->sideload_fix && response.products.count == 0) {
        @try {
            id reqInt = [request valueForKey:@"_productsRequestInternal"];
            NSSet<NSString *> *pids = [reqInt valueForKey:@"_productIdentifiers"];
            if ([pids isKindOfClass:[NSSet class]] && pids.count > 0) {
                NSMutableArray<SKProduct *> *fakeProds = [NSMutableArray arrayWithCapacity:pids.count];
                NSLocale *loc = [NSLocale localeWithLocaleIdentifier:@"en_US"];
                for (NSString *pid in pids) {
                    SKProduct *sp = [[SKProduct alloc] init];
                    SEL sPrice = sel_registerName("_setPrice:");
                    SEL sLoc = sel_registerName("_setPriceLocale:");
                    SEL sId = sel_registerName("_setProductIdentifier:");
                    SEL sTitle = sel_registerName("_setLocalizedTitle:");
                    SEL sDesc = sel_registerName("_setLocalizedDescription:");
                    if ([sp respondsToSelector:sPrice]) ((void (*)(id, SEL, id))objc_msgSend)(sp, sPrice, [NSDecimalNumber zero]);
                    if ([sp respondsToSelector:sLoc]) ((void (*)(id, SEL, id))objc_msgSend)(sp, sLoc, loc);
                    if ([sp respondsToSelector:sId]) ((void (*)(id, SEL, id))objc_msgSend)(sp, sId, pid);
                    if ([sp respondsToSelector:sTitle]) ((void (*)(id, SEL, id))objc_msgSend)(sp, sTitle, pid);
                    if ([sp respondsToSelector:sDesc]) ((void (*)(id, SEL, id))objc_msgSend)(sp, sDesc, pid);
                    [fakeProds addObject:sp];
                    sn_receipt_record_product(pid, sn_receipt_is_subscription(pid), [NSDecimalNumber zero]);
                }
                SKProductsResponse *fr = [[SKProductsResponse alloc] init];
                SEL sProds = sel_registerName("_setProducts:");
                if ([fr respondsToSelector:sProds]) {
                    ((void (*)(id, SEL, id))objc_msgSend)(fr, sProds, fakeProds);
                    outResp = fr;
                }
            }
        } @catch (NSException *ex) {
            (void)ex;
        }
    }

    IMP orig = lookup_orig_pd(self);
    if (orig && orig != (IMP)hook_products_did_receive) {
        ((void (*)(id, SEL, SKProductsRequest *, SKProductsResponse *))orig)(self, _cmd, request, outResp);
    }
}

static void ensure_products_delegate_hooked(Class cls) {
    if (!cls) return;
    SEL sel = @selector(productsRequest:didReceiveResponse:);
    os_unfair_lock_lock(&g_pd_lock);
    for (size_t i = 0; i < g_pd_cnt; i++) {
        if (g_pd_recs[i].cls == cls) {
            os_unfair_lock_unlock(&g_pd_lock);
            return;
        }
    }
    Method m = class_getInstanceMethod(cls, sel);
    if (!m || method_getImplementation(m) == (IMP)hook_products_did_receive) {
        os_unfair_lock_unlock(&g_pd_lock);
        return;
    }
    IMP orig = NULL;
    if (sn_swizzle_instance(cls, sel, (IMP)hook_products_did_receive, &orig) &&
        orig && orig != (IMP)hook_products_did_receive && g_pd_cnt < SN_MAX_PD_CLASSES) {
        g_pd_recs[g_pd_cnt].cls = cls;
        g_pd_recs[g_pd_cnt].orig = orig;
        g_pd_cnt++;
    }
    os_unfair_lock_unlock(&g_pd_lock);
}

static void hook_reqSetDelegate(id self, SEL _cmd, id<SKProductsRequestDelegate> delegate) {
    if (delegate) {
        ensure_products_delegate_hooked(object_getClass(delegate));
    }
    if (orig_reqSetDelegate) orig_reqSetDelegate(self, _cmd, delegate);
}

void sn_sk1_install_hooks(void) {
    static bool installed = false;
    if (installed) return;
    installed = true;

    Class pq = [SKPaymentQueue class];
    sn_swizzle_class(pq, @selector(canMakePayments), (IMP)hook_canMakePayments, (IMP *)&orig_canMakePayments);
    sn_swizzle_instance(pq, @selector(addTransactionObserver:), (IMP)hook_addTransactionObserver, (IMP *)&orig_addTransactionObserver);
    sn_swizzle_instance(pq, @selector(removeTransactionObserver:), (IMP)hook_removeTransactionObserver, (IMP *)&orig_removeTransactionObserver);
    sn_swizzle_instance(pq, @selector(addPayment:), (IMP)hook_addPayment, (IMP *)&orig_addPayment);
    sn_swizzle_instance(pq, @selector(finishTransaction:), (IMP)hook_finishTransaction, (IMP *)&orig_finishTransaction);
    sn_swizzle_instance(pq, @selector(restoreCompletedTransactions), (IMP)hook_restoreTransactions, (IMP *)&orig_restoreTransactions);
    sn_swizzle_instance(pq, @selector(restoreCompletedTransactionsWithApplicationUsername:), (IMP)hook_restoreTransactionsUser, (IMP *)&orig_restoreTransactionsUser);
    sn_swizzle_instance(pq, @selector(transactions), (IMP)hook_queueTransactions, (IMP *)&orig_queueTransactions);

    Class txCls = [SKPaymentTransaction class];
    sn_swizzle_instance(txCls, @selector(transactionState), (IMP)hook_txState, (IMP *)&orig_txState);
    sn_swizzle_instance(txCls, @selector(error), (IMP)hook_txError, (IMP *)&orig_txError);
    sn_swizzle_instance(txCls, @selector(transactionIdentifier), (IMP)hook_txIdentifier, (IMP *)&orig_txIdentifier);
    sn_swizzle_instance(txCls, @selector(transactionDate), (IMP)hook_txDate, (IMP *)&orig_txDate);
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    sn_swizzle_instance(txCls, @selector(transactionReceipt), (IMP)hook_txReceipt, (IMP *)&orig_txReceipt);
#pragma clang diagnostic pop

    sn_swizzle_instance([SKProduct class], @selector(price), (IMP)hook_productPrice, (IMP *)&orig_productPrice);
    sn_swizzle_instance([SKProductsRequest class], @selector(setDelegate:), (IMP)hook_reqSetDelegate, (IMP *)&orig_reqSetDelegate);
    sn_logf("SK1", "Installed SK1 hooks");
}
