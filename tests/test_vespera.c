#include "sn_asn1.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static bool dummy_sign(void *ctx, const uint8_t *msg, size_t msg_len, uint8_t *sig_out, size_t *sig_len) {
    (void)ctx;
    (void)msg;
    (void)msg_len;
    static const uint8_t kDerSig[] = {
        0x30, 0x45,
        0x02, 0x21, 0x00,
        0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x21, 0x22, 0x23, 0x24,
        0x25, 0x26, 0x27, 0x28, 0x31, 0x32, 0x33, 0x34,
        0x02, 0x20,
        0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x51, 0x52, 0x53, 0x54,
        0x55, 0x56, 0x57, 0x58, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
        0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78
    };
    if (*sig_len < sizeof(kDerSig)) return false;
    memcpy(sig_out, kDerSig, sizeof(kDerSig));
    *sig_len = sizeof(kDerSig);
    return true;
}

static size_t read_der_tlv_len(const uint8_t *buf, size_t total, size_t *hdr_len) {
    assert(total >= 2U);
    uint8_t l0 = buf[1];
    if ((l0 & 0x80U) == 0) {
        *hdr_len = 2U;
        return l0;
    }
    size_t n = l0 & 0x7fU;
    assert(n > 0 && n <= 3U && 2U + n <= total);
    size_t v = 0;
    for (size_t i = 0; i < n; i++) v = (v << 8) | buf[2U + i];
    *hdr_len = 2U + n;
    return v;
}

static void test_receipt_and_pkcs7(void) {
    uint8_t opaque[16] = {1, 2, 3, 4};
    uint8_t sha1[20] = {9, 8, 7, 6};
    sn_inapp_item_t items[2] = {
        {
            .product_id = "com.example.pro",
            .transaction_id = "20000001",
            .original_transaction_id = "20000001",
            .purchase_date_rfc3339 = "2026-12-24T00:00:00Z",
            .original_purchase_date_rfc3339 = "2026-12-24T00:00:00Z",
            .expires_date_rfc3339 = "2027-12-24T00:00:00Z",
            .quantity = 1ULL,
        },
        {
            .product_id = "com.example.coins100",
            .transaction_id = "20000002",
            .original_transaction_id = "20000002",
            .purchase_date_rfc3339 = "2026-12-24T00:00:00Z",
            .original_purchase_date_rfc3339 = "2026-12-24T00:00:00Z",
            .expires_date_rfc3339 = NULL,
            .quantity = 2ULL,
        },
    };
    sn_receipt_spec_t spec = {
        .bundle_id = "com.example.app",
        .app_version = "1.2.3",
        .original_app_version = "1.0",
        .creation_date_rfc3339 = "2026-12-24T00:00:00Z",
        .opaque_value = opaque,
        .opaque_len = sizeof(opaque),
        .sha1_hash = sha1,
        .sha1_len = sizeof(sha1),
        .items = items,
        .item_count = 2U,
    };

    sn_buf_t payload;
    sn_buf_init(&payload, 512U);
    assert(sn_build_receipt_payload(&payload, &spec));
    assert(payload.data[0] == 0x31);
    size_t hdr = 0;
    size_t plen = read_der_tlv_len(payload.data, payload.len, &hdr);
    assert(hdr + plen == payload.len);

    uint8_t fake_pub[65];
    memset(fake_pub, 0x42, sizeof(fake_pub));
    fake_pub[0] = 0x04;

    sn_buf_t cert;
    sn_buf_init(&cert, 512U);
    assert(sn_build_ec_p256_x509(&cert, fake_pub, sizeof(fake_pub), 12345ULL, "Receipt Signer", dummy_sign, NULL));
    assert(cert.data[0] == 0x30);
    size_t clen = read_der_tlv_len(cert.data, cert.len, &hdr);
    assert(hdr + clen == cert.len);

    sn_buf_t p7;
    sn_buf_init(&p7, 1024U);
    assert(sn_build_pkcs7_signed_data(&p7, payload.data, payload.len, cert.data, cert.len, 12345ULL, "Receipt Signer", dummy_sign, NULL));
    assert(p7.data[0] == 0x30);
    size_t p7len = read_der_tlv_len(p7.data, p7.len, &hdr);
    assert(hdr + p7len == p7.len);

    sn_buf_free(&payload);
    sn_buf_free(&cert);
    sn_buf_free(&p7);
}

static void test_base64_and_der_sig(void) {
    sn_buf_t b1, b2;
    sn_buf_init(&b1, 32U);
    sn_buf_init(&b2, 32U);
    assert(sn_base64_encode(&b1, (const uint8_t *)"hello", 5U, false));
    assert(b1.len == 8U && memcmp(b1.data, "aGVsbG8=", 8U) == 0);
    assert(sn_base64_encode(&b2, (const uint8_t *)"\xfb\xff", 2U, true));
    assert(b2.len == 3U && memcmp(b2.data, "-_8", 3U) == 0);
    sn_buf_free(&b1);
    sn_buf_free(&b2);

    uint8_t sig[128];
    size_t slen = sizeof(sig);
    assert(dummy_sign(NULL, NULL, 0, sig, &slen));
    uint8_t raw64[64];
    assert(sn_ecdsa_der_to_raw64(sig, slen, raw64));
    assert(raw64[0] == 0xaa && raw64[31] == 0x34);
    assert(raw64[32] == 0x41 && raw64[63] == 0x78);
}

int main(void) {
    test_receipt_and_pkcs7();
    test_base64_and_der_sig();
    printf("vespera unit tests: all assertions passed\n");
    return 0;
}
