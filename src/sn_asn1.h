#ifndef SN_ASN1_H
#define SN_ASN1_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    bool oom;
} sn_buf_t;

void sn_buf_init(sn_buf_t *b, size_t initial_cap);
void sn_buf_free(sn_buf_t *b);
bool sn_buf_append(sn_buf_t *b, const void *src, size_t n);
bool sn_buf_append_byte(sn_buf_t *b, uint8_t v);

bool sn_asn1_wrap_tlv(sn_buf_t *out, uint8_t tag, const uint8_t *val, size_t val_len);
bool sn_asn1_encode_int_u64(sn_buf_t *out, uint64_t v);
bool sn_asn1_encode_oid(sn_buf_t *out, const uint8_t *oid_bytes, size_t oid_len);
bool sn_asn1_encode_utf8(sn_buf_t *out, const char *s);
bool sn_asn1_encode_ia5(sn_buf_t *out, const char *s);
bool sn_asn1_encode_utc_time(sn_buf_t *out, const char *utc_13);

typedef struct {
    const char *product_id;
    const char *transaction_id;
    const char *original_transaction_id;
    const char *purchase_date_rfc3339;
    const char *original_purchase_date_rfc3339;
    const char *expires_date_rfc3339; /* NULL if non-subscription */
    uint64_t quantity;
} sn_inapp_item_t;

typedef struct {
    const char *bundle_id;
    const char *app_version;
    const char *original_app_version;
    const char *creation_date_rfc3339;
    const uint8_t *opaque_value;   /* 16 bytes */
    size_t opaque_len;
    const uint8_t *sha1_hash;      /* 20 bytes */
    size_t sha1_len;
    const sn_inapp_item_t *items;
    size_t item_count;
} sn_receipt_spec_t;

bool sn_build_receipt_payload(sn_buf_t *out, const sn_receipt_spec_t *spec);

/* Callback signs `digest_or_msg` (raw bytes of length msg_len) using ECDSA P-256 SHA-256,
 * writing DER-encoded ECDSA signature into `sig_out` (capacity `*sig_len` on entry, actual on exit). */
typedef bool (*sn_ecdsa_sha256_sign_fn)(void *ctx,
                                        const uint8_t *msg,
                                        size_t msg_len,
                                        uint8_t *sig_out,
                                        size_t *sig_len);

/* Builds a minimal valid DER X.509 v3 certificate for an EC P-256 X9.62 uncompressed public key (65 bytes). */
bool sn_build_ec_p256_x509(sn_buf_t *out_cert,
                           const uint8_t *pub_x962_65,
                           size_t pub_len,
                           uint64_t serial_num,
                           const char *common_name,
                           sn_ecdsa_sha256_sign_fn sign_fn,
                           void *sign_ctx);

/* Wraps `payload` inside a DER PKCS#7 ContentInfo (SignedData) signed with `cert_der`. */
bool sn_build_pkcs7_signed_data(sn_buf_t *out_pkcs7,
                                const uint8_t *payload,
                                size_t payload_len,
                                const uint8_t *cert_der,
                                size_t cert_len,
                                uint64_t serial_num,
                                const char *common_name,
                                sn_ecdsa_sha256_sign_fn sign_fn,
                                void *sign_ctx);

/* Base64 & Base64URL encoding utilities. Caller frees returned buffer or uses sn_buf_t. */
bool sn_base64_encode(sn_buf_t *out, const uint8_t *in, size_t len, bool url_safe_no_pad);

/* Converts ASN.1 X9.62 DER ECDSA signature (SEQUENCE { INTEGER r, INTEGER s }) to raw 64-byte (r || s) for ES256 JWS. */
bool sn_ecdsa_der_to_raw64(const uint8_t *der, size_t der_len, uint8_t raw64[64]);

#ifdef __cplusplus
}
#endif

#endif /* SN_ASN1_H */
