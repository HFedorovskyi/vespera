#ifndef SN_RECEIPT_H
#define SN_RECEIPT_H

#import <Foundation/Foundation.h>
#include <stdbool.h>

void sn_receipt_record_product(NSString *productId, BOOL isSubscription, NSDecimalNumber *price);
void sn_receipt_mark_active_purchase(NSString *productId, BOOL isSubscription, NSString *transactionId);
NSArray<NSString *> *sn_receipt_known_products(void);
BOOL sn_receipt_is_subscription(NSString *productId);

NSData *sn_receipt_cert_der(void);
NSData *sn_receipt_xcode_cert_der(void);
NSData *sn_receipt_generate_pkcs7(NSString *extraProductId);
NSURL *sn_receipt_ensure_file_url(NSString *extraProductId);

NSString *sn_receipt_generate_jws(NSString *productId,
                                  NSString *transactionId,
                                  NSString *originalTxId,
                                  BOOL isSubscription);

NSString *sn_receipt_generate_jws_with_token(NSString *productId,
                                             NSString *transactionId,
                                             NSString *originalTxId,
                                             BOOL isSubscription,
                                             NSString *appAccountToken);

NSString *sn_receipt_generate_app_transaction_jws(void);

NSData *sn_receipt_build_verify_json(NSData *requestBody);

void sn_receipt_install_hooks(void);

#endif /* SN_RECEIPT_H */
