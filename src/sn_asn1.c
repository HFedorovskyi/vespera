#include "sn_asn1.h"

#include <stdlib.h>
#include <string.h>

void sn_buf_init(sn_buf_t *b, size_t initial_cap) {
    if (!b) return;
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->oom = false;
    if (initial_cap > 0) {
        b->data = (uint8_t *)malloc(initial_cap);
        if (!b->data) {
            b->oom = true;
            return;
        }
        b->cap = initial_cap;
    }
}

void sn_buf_free(sn_buf_t *b) {
    if (!b) return;
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->oom = false;
}

static bool sn_buf_ensure(sn_buf_t *b, size_t add) {
    if (!b || b->oom) return false;
    if (add > SIZE_MAX - b->len) {
        b->oom = true;
        return false;
    }
    size_t need = b->len + add;
    if (need <= b->cap) return true;
    size_t ncap = b->cap ? b->cap : 128U;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2U) {
            ncap = need;
            break;
        }
        ncap *= 2U;
    }
    uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
    if (!nd) {
        b->oom = true;
        return false;
    }
    b->data = nd;
    b->cap = ncap;
    return true;
}

bool sn_buf_append(sn_buf_t *b, const void *src, size_t n) {
    if (n == 0) return true;
    if (!src || !sn_buf_ensure(b, n)) return false;
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return true;
}

bool sn_buf_append_byte(sn_buf_t *b, uint8_t v) {
    return sn_buf_append(b, &v, 1);
}

static bool sn_asn1_append_len(sn_buf_t *b, size_t len) {
    if (len < 128U) {
        return sn_buf_append_byte(b, (uint8_t)len);
    }
    uint8_t tmp[sizeof(size_t)];
    size_t cnt = 0;
    size_t v = len;
    while (v > 0) {
        tmp[sizeof(tmp) - 1U - cnt] = (uint8_t)(v & 0xffU);
        cnt++;
        v >>= 8;
    }
    if (!sn_buf_append_byte(b, (uint8_t)(0x80U | cnt))) return false;
    return sn_buf_append(b, tmp + sizeof(tmp) - cnt, cnt);
}

bool sn_asn1_wrap_tlv(sn_buf_t *out, uint8_t tag, const uint8_t *val, size_t val_len) {
    if (!sn_buf_append_byte(out, tag)) return false;
    if (!sn_asn1_append_len(out, val_len)) return false;
    if (val_len > 0 && !sn_buf_append(out, val, val_len)) return false;
    return true;
}

bool sn_asn1_encode_int_u64(sn_buf_t *out, uint64_t v) {
    uint8_t bytes[9];
    size_t pos = sizeof(bytes);
    if (v == 0) {
        bytes[--pos] = 0;
    } else {
        while (v > 0) {
            bytes[--pos] = (uint8_t)(v & 0xffU);
            v >>= 8;
        }
        if (bytes[pos] & 0x80U) {
            bytes[--pos] = 0;
        }
    }
    return sn_asn1_wrap_tlv(out, 0x02, bytes + pos, sizeof(bytes) - pos);
}

bool sn_asn1_encode_oid(sn_buf_t *out, const uint8_t *oid_bytes, size_t oid_len) {
    return sn_asn1_wrap_tlv(out, 0x06, oid_bytes, oid_len);
}

bool sn_asn1_encode_utf8(sn_buf_t *out, const char *s) {
    size_t sl = s ? strlen(s) : 0;
    return sn_asn1_wrap_tlv(out, 0x0c, (const uint8_t *)(s ? s : ""), sl);
}

bool sn_asn1_encode_ia5(sn_buf_t *out, const char *s) {
    size_t sl = s ? strlen(s) : 0;
    return sn_asn1_wrap_tlv(out, 0x16, (const uint8_t *)(s ? s : ""), sl);
}

bool sn_asn1_encode_utc_time(sn_buf_t *out, const char *utc_13) {
    size_t sl = utc_13 ? strlen(utc_13) : 0;
    return sn_asn1_wrap_tlv(out, 0x17, (const uint8_t *)(utc_13 ? utc_13 : ""), sl);
}

static bool append_receipt_attr_raw(sn_buf_t *set_buf, uint64_t attr_type, const uint8_t *val, size_t val_len) {
    sn_buf_t seq;
    sn_buf_init(&seq, val_len + 32U);
    bool ok = sn_asn1_encode_int_u64(&seq, attr_type) &&
              sn_asn1_encode_int_u64(&seq, 1ULL) &&
              sn_asn1_wrap_tlv(&seq, 0x04, val, val_len) &&
              sn_asn1_wrap_tlv(set_buf, 0x30, seq.data, seq.len);
    sn_buf_free(&seq);
    return ok;
}

static bool append_receipt_attr_tlv(sn_buf_t *set_buf, uint64_t attr_type, const sn_buf_t *inner_tlv) {
    return append_receipt_attr_raw(set_buf, attr_type, inner_tlv->data, inner_tlv->len);
}

static bool append_receipt_attr_utf8(sn_buf_t *set_buf, uint64_t attr_type, const char *s) {
    if (!s) return true;
    sn_buf_t t;
    sn_buf_init(&t, strlen(s) + 8U);
    bool ok = sn_asn1_encode_utf8(&t, s) && append_receipt_attr_tlv(set_buf, attr_type, &t);
    sn_buf_free(&t);
    return ok;
}

static bool append_receipt_attr_ia5(sn_buf_t *set_buf, uint64_t attr_type, const char *s) {
    if (!s) return true;
    sn_buf_t t;
    sn_buf_init(&t, strlen(s) + 8U);
    bool ok = sn_asn1_encode_ia5(&t, s) && append_receipt_attr_tlv(set_buf, attr_type, &t);
    sn_buf_free(&t);
    return ok;
}

static bool append_receipt_attr_int(sn_buf_t *set_buf, uint64_t attr_type, uint64_t v) {
    sn_buf_t t;
    sn_buf_init(&t, 16U);
    bool ok = sn_asn1_encode_int_u64(&t, v) && append_receipt_attr_tlv(set_buf, attr_type, &t);
    sn_buf_free(&t);
    return ok;
}

bool sn_build_receipt_payload(sn_buf_t *out, const sn_receipt_spec_t *spec) {
    if (!out || !spec || !spec->bundle_id) return false;
    sn_buf_t top_set;
    sn_buf_init(&top_set, 1024U);
    bool ok = true;

    ok = ok && append_receipt_attr_utf8(&top_set, 2ULL, spec->bundle_id);
    if (spec->app_version) ok = ok && append_receipt_attr_utf8(&top_set, 3ULL, spec->app_version);
    if (spec->opaque_value && spec->opaque_len > 0) {
        ok = ok && append_receipt_attr_raw(&top_set, 4ULL, spec->opaque_value, spec->opaque_len);
    }
    if (spec->sha1_hash && spec->sha1_len > 0) {
        ok = ok && append_receipt_attr_raw(&top_set, 5ULL, spec->sha1_hash, spec->sha1_len);
    }
    if (spec->creation_date_rfc3339) {
        ok = ok && append_receipt_attr_ia5(&top_set, 12ULL, spec->creation_date_rfc3339);
    }
    if (spec->original_app_version) {
        ok = ok && append_receipt_attr_utf8(&top_set, 19ULL, spec->original_app_version);
    }

    for (size_t i = 0; i < spec->item_count && ok; i++) {
        const sn_inapp_item_t *it = &spec->items[i];
        if (!it->product_id) continue;
        sn_buf_t item_set, item_wrap;
        sn_buf_init(&item_set, 256U);
        sn_buf_init(&item_wrap, 280U);
        uint64_t qty = it->quantity ? it->quantity : 1ULL;
        ok = ok && append_receipt_attr_int(&item_set, 1701ULL, qty);
        ok = ok && append_receipt_attr_utf8(&item_set, 1702ULL, it->product_id);
        ok = ok && append_receipt_attr_utf8(&item_set, 1703ULL, it->transaction_id ? it->transaction_id : "1000000000000001");
        ok = ok && append_receipt_attr_ia5(&item_set, 1704ULL, it->purchase_date_rfc3339 ? it->purchase_date_rfc3339 : spec->creation_date_rfc3339);
        ok = ok && append_receipt_attr_utf8(&item_set, 1705ULL, it->original_transaction_id ? it->original_transaction_id : (it->transaction_id ? it->transaction_id : "1000000000000001"));
        ok = ok && append_receipt_attr_ia5(&item_set, 1706ULL, it->original_purchase_date_rfc3339 ? it->original_purchase_date_rfc3339 : (it->purchase_date_rfc3339 ? it->purchase_date_rfc3339 : spec->creation_date_rfc3339));
        if (it->expires_date_rfc3339 && it->expires_date_rfc3339[0] != '\0') {
            ok = ok && append_receipt_attr_ia5(&item_set, 1708ULL, it->expires_date_rfc3339);
        }
        ok = ok && sn_asn1_wrap_tlv(&item_wrap, 0x31, item_set.data, item_set.len);
        ok = ok && append_receipt_attr_raw(&top_set, 17ULL, item_wrap.data, item_wrap.len);
        sn_buf_free(&item_set);
        sn_buf_free(&item_wrap);
    }

    ok = ok && sn_asn1_wrap_tlv(out, 0x31, top_set.data, top_set.len);
    sn_buf_free(&top_set);
    return ok;
}

/* OIDs */
static const uint8_t kOidSha256[]          = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 }; /* 2.16.840.1.101.3.4.2.1 */
static const uint8_t kOidEcdsaWithSha256[] = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };       /* 1.2.840.10045.4.3.2 */
static const uint8_t kOidEcPublicKey[]     = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };             /* 1.2.840.10045.2.1 */
static const uint8_t kOidPrime256v1[]      = { 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };       /* 1.2.840.10045.3.1.7 */
static const uint8_t kOidCommonName[]      = { 0x55, 0x04, 0x03 };                                     /* 2.5.4.3 */
static const uint8_t kOidPkcs7Data[]       = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01 }; /* 1.2.840.113549.1.7.1 */
static const uint8_t kOidPkcs7SignedData[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02 }; /* 1.2.840.113549.1.7.2 */

static bool build_alg_id(sn_buf_t *out, const uint8_t *oid, size_t oid_len,
                         const uint8_t *param_oid, size_t param_len, bool add_null_param) {
    sn_buf_t body;
    sn_buf_init(&body, 32U);
    bool ok = sn_asn1_encode_oid(&body, oid, oid_len);
    if (ok && param_oid && param_len > 0) {
        ok = sn_asn1_encode_oid(&body, param_oid, param_len);
    } else if (ok && add_null_param) {
        ok = sn_asn1_wrap_tlv(&body, 0x05, NULL, 0);
    }
    ok = ok && sn_asn1_wrap_tlv(out, 0x30, body.data, body.len);
    sn_buf_free(&body);
    return ok;
}

static bool build_cn_name(sn_buf_t *out, const char *cn) {
    sn_buf_t atv, rdn, name;
    sn_buf_init(&atv, 64U);
    sn_buf_init(&rdn, 64U);
    sn_buf_init(&name, 80U);
    bool ok = sn_asn1_encode_oid(&atv, kOidCommonName, sizeof(kOidCommonName)) &&
              sn_asn1_encode_utf8(&atv, cn ? cn : "Apple Store Receipt") &&
              sn_asn1_wrap_tlv(&name, 0x30, atv.data, atv.len) &&
              sn_asn1_wrap_tlv(&rdn, 0x31, name.data, name.len) &&
              sn_asn1_wrap_tlv(out, 0x30, rdn.data, rdn.len);
    sn_buf_free(&atv);
    sn_buf_free(&rdn);
    sn_buf_free(&name);
    return ok;
}

bool sn_build_ec_p256_x509(sn_buf_t *out_cert,
                           const uint8_t *pub_x962_65,
                           size_t pub_len,
                           uint64_t serial_num,
                           const char *common_name,
                           sn_ecdsa_sha256_sign_fn sign_fn,
                           void *sign_ctx) {
    if (!out_cert || !pub_x962_65 || pub_len != 65U || !sign_fn) return false;

    sn_buf_t tbs_inner, tbs_der, ver_inner, ver_ctx, validity, spki_inner, spki, bitstr, alg;
    sn_buf_init(&tbs_inner, 256U);
    sn_buf_init(&tbs_der, 300U);
    sn_buf_init(&ver_inner, 8U);
    sn_buf_init(&ver_ctx, 16U);
    sn_buf_init(&validity, 40U);
    sn_buf_init(&spki_inner, 128U);
    sn_buf_init(&spki, 140U);
    sn_buf_init(&bitstr, 80U);
    sn_buf_init(&alg, 32U);

    bool ok = sn_asn1_encode_int_u64(&ver_inner, 2ULL) &&
              sn_asn1_wrap_tlv(&ver_ctx, 0xa0, ver_inner.data, ver_inner.len) &&
              sn_buf_append(&tbs_inner, ver_ctx.data, ver_ctx.len) &&
              sn_asn1_encode_int_u64(&tbs_inner, serial_num ? serial_num : 1ULL) &&
              build_alg_id(&alg, kOidEcdsaWithSha256, sizeof(kOidEcdsaWithSha256), NULL, 0, false) &&
              sn_buf_append(&tbs_inner, alg.data, alg.len) &&
              build_cn_name(&tbs_inner, common_name) &&
              sn_asn1_encode_utc_time(&validity, "240101000000Z") &&
              sn_asn1_encode_utc_time(&validity, "350101000000Z") &&
              sn_asn1_wrap_tlv(&tbs_inner, 0x30, validity.data, validity.len) &&
              build_cn_name(&tbs_inner, common_name) &&
              build_alg_id(&spki_inner, kOidEcPublicKey, sizeof(kOidEcPublicKey),
                           kOidPrime256v1, sizeof(kOidPrime256v1), false) &&
              sn_buf_append_byte(&bitstr, 0x00) &&
              sn_buf_append(&bitstr, pub_x962_65, pub_len) &&
              sn_asn1_wrap_tlv(&spki_inner, 0x03, bitstr.data, bitstr.len) &&
              sn_asn1_wrap_tlv(&spki, 0x30, spki_inner.data, spki_inner.len) &&
              sn_buf_append(&tbs_inner, spki.data, spki.len) &&
              sn_asn1_wrap_tlv(&tbs_der, 0x30, tbs_inner.data, tbs_inner.len);

    if (ok) {
        uint8_t sig_raw[128];
        size_t sig_len = sizeof(sig_raw);
        ok = sign_fn(sign_ctx, tbs_der.data, tbs_der.len, sig_raw, &sig_len);
        if (ok) {
            sn_buf_t sig_bs, cert_inner;
            sn_buf_init(&sig_bs, sig_len + 2U);
            sn_buf_init(&cert_inner, tbs_der.len + alg.len + sig_len + 16U);
            ok = sn_buf_append_byte(&sig_bs, 0x00) &&
                 sn_buf_append(&sig_bs, sig_raw, sig_len) &&
                 sn_buf_append(&cert_inner, tbs_der.data, tbs_der.len) &&
                 sn_buf_append(&cert_inner, alg.data, alg.len) &&
                 sn_asn1_wrap_tlv(&cert_inner, 0x03, sig_bs.data, sig_bs.len) &&
                 sn_asn1_wrap_tlv(out_cert, 0x30, cert_inner.data, cert_inner.len);
            sn_buf_free(&sig_bs);
            sn_buf_free(&cert_inner);
        }
    }

    sn_buf_free(&tbs_inner);
    sn_buf_free(&tbs_der);
    sn_buf_free(&ver_inner);
    sn_buf_free(&ver_ctx);
    sn_buf_free(&validity);
    sn_buf_free(&spki_inner);
    sn_buf_free(&spki);
    sn_buf_free(&bitstr);
    sn_buf_free(&alg);
    return ok;
}

bool sn_build_pkcs7_signed_data(sn_buf_t *out_pkcs7,
                                const uint8_t *payload,
                                size_t payload_len,
                                const uint8_t *cert_der,
                                size_t cert_len,
                                uint64_t serial_num,
                                const char *common_name,
                                sn_ecdsa_sha256_sign_fn sign_fn,
                                void *sign_ctx) {
    if (!out_pkcs7 || !payload || !cert_der || cert_len == 0 || !sign_fn) return false;

    uint8_t sig_raw[128];
    size_t sig_len = sizeof(sig_raw);
    if (!sign_fn(sign_ctx, payload, payload_len, sig_raw, &sig_len)) {
        return false;
    }

    sn_buf_t sha_alg, digest_set, encap_oct, encap_ctx, encap_seq;
    sn_buf_t cert_ctx, iss_ser, sig_alg, signer_seq, signer_set;
    sn_buf_t sd_inner, sd_seq, sd_ctx, ci_inner;

    sn_buf_init(&sha_alg, 32U);
    sn_buf_init(&digest_set, 40U);
    sn_buf_init(&encap_oct, payload_len + 16U);
    sn_buf_init(&encap_ctx, payload_len + 32U);
    sn_buf_init(&encap_seq, payload_len + 64U);
    sn_buf_init(&cert_ctx, cert_len + 16U);
    sn_buf_init(&iss_ser, 128U);
    sn_buf_init(&sig_alg, 32U);
    sn_buf_init(&signer_seq, 256U);
    sn_buf_init(&signer_set, 280U);
    sn_buf_init(&sd_inner, payload_len + cert_len + 512U);
    sn_buf_init(&sd_seq, payload_len + cert_len + 540U);
    sn_buf_init(&sd_ctx, payload_len + cert_len + 560U);
    sn_buf_init(&ci_inner, payload_len + cert_len + 590U);

    bool ok = build_alg_id(&sha_alg, kOidSha256, sizeof(kOidSha256), NULL, 0, true) &&
              sn_asn1_wrap_tlv(&digest_set, 0x31, sha_alg.data, sha_alg.len) &&
              sn_asn1_encode_oid(&encap_seq, kOidPkcs7Data, sizeof(kOidPkcs7Data)) &&
              sn_asn1_wrap_tlv(&encap_oct, 0x04, payload, payload_len) &&
              sn_asn1_wrap_tlv(&encap_ctx, 0xa0, encap_oct.data, encap_oct.len) &&
              sn_buf_append(&encap_seq, encap_ctx.data, encap_ctx.len) &&
              sn_asn1_wrap_tlv(&sd_inner, 0x02, (const uint8_t *)"\x01", 1) &&
              sn_buf_append(&sd_inner, digest_set.data, digest_set.len);

    if (ok) {
        sn_buf_t ci_data;
        sn_buf_init(&ci_data, encap_seq.len + 16U);
        ok = sn_asn1_wrap_tlv(&ci_data, 0x30, encap_seq.data, encap_seq.len) &&
             sn_buf_append(&sd_inner, ci_data.data, ci_data.len);
        sn_buf_free(&ci_data);
    }

    ok = ok &&
         sn_asn1_wrap_tlv(&cert_ctx, 0xa0, cert_der, cert_len) &&
         sn_buf_append(&sd_inner, cert_ctx.data, cert_ctx.len);

    if (ok) {
        sn_buf_t iss_seq;
        sn_buf_init(&iss_seq, 140U);
        ok = build_cn_name(&iss_ser, common_name) &&
             sn_asn1_encode_int_u64(&iss_ser, serial_num ? serial_num : 1ULL) &&
             sn_asn1_wrap_tlv(&iss_seq, 0x30, iss_ser.data, iss_ser.len) &&
             sn_asn1_encode_int_u64(&signer_seq, 1ULL) &&
             sn_buf_append(&signer_seq, iss_seq.data, iss_seq.len) &&
             sn_buf_append(&signer_seq, sha_alg.data, sha_alg.len) &&
             build_alg_id(&sig_alg, kOidEcdsaWithSha256, sizeof(kOidEcdsaWithSha256), NULL, 0, false) &&
             sn_buf_append(&signer_seq, sig_alg.data, sig_alg.len) &&
             sn_asn1_wrap_tlv(&signer_seq, 0x04, sig_raw, sig_len);
        sn_buf_free(&iss_seq);
    }

    if (ok) {
        sn_buf_t si_wrap;
        sn_buf_init(&si_wrap, signer_seq.len + 16U);
        ok = sn_asn1_wrap_tlv(&si_wrap, 0x30, signer_seq.data, signer_seq.len) &&
             sn_asn1_wrap_tlv(&signer_set, 0x31, si_wrap.data, si_wrap.len) &&
             sn_buf_append(&sd_inner, signer_set.data, signer_set.len) &&
             sn_asn1_wrap_tlv(&sd_seq, 0x30, sd_inner.data, sd_inner.len) &&
             sn_asn1_wrap_tlv(&sd_ctx, 0xa0, sd_seq.data, sd_seq.len) &&
             sn_asn1_encode_oid(&ci_inner, kOidPkcs7SignedData, sizeof(kOidPkcs7SignedData)) &&
             sn_buf_append(&ci_inner, sd_ctx.data, sd_ctx.len) &&
             sn_asn1_wrap_tlv(out_pkcs7, 0x30, ci_inner.data, ci_inner.len);
        sn_buf_free(&si_wrap);
    }

    sn_buf_free(&sha_alg);
    sn_buf_free(&digest_set);
    sn_buf_free(&encap_oct);
    sn_buf_free(&encap_ctx);
    sn_buf_free(&encap_seq);
    sn_buf_free(&cert_ctx);
    sn_buf_free(&iss_ser);
    sn_buf_free(&sig_alg);
    sn_buf_free(&signer_seq);
    sn_buf_free(&signer_set);
    sn_buf_free(&sd_inner);
    sn_buf_free(&sd_seq);
    sn_buf_free(&sd_ctx);
    sn_buf_free(&ci_inner);
    return ok;
}

bool sn_base64_encode(sn_buf_t *out, const uint8_t *in, size_t len, bool url_safe_no_pad) {
    if (!out) return false;
    if (len == 0) return true;
    if (!in) return false;
    static const char kStd[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static const char kUrl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const char *tbl = url_safe_no_pad ? kUrl : kStd;
    size_t i = 0;
    while (i < len) {
        uint32_t a = in[i++];
        uint32_t b = (i < len) ? in[i++] : 0U;
        uint32_t c = (i < len) ? in[i++] : 0U;
        size_t rem = (i > len) ? (i - len) : 0U; /* unused check; recompute from start */
        (void)rem;
        size_t chunk_len = 3U;
        if (i == len) {
            size_t mod = len % 3U;
            if (mod != 0U) chunk_len = mod;
        }
        uint32_t triple = (a << 16) | (b << 8) | c;
        if (!sn_buf_append_byte(out, (uint8_t)tbl[(triple >> 18) & 0x3fU]) ||
            !sn_buf_append_byte(out, (uint8_t)tbl[(triple >> 12) & 0x3fU])) {
            return false;
        }
        if (chunk_len >= 2U) {
            if (!sn_buf_append_byte(out, (uint8_t)tbl[(triple >> 6) & 0x3fU])) return false;
        } else if (!url_safe_no_pad) {
            if (!sn_buf_append_byte(out, '=')) return false;
        }
        if (chunk_len >= 3U) {
            if (!sn_buf_append_byte(out, (uint8_t)tbl[triple & 0x3fU])) return false;
        } else if (!url_safe_no_pad) {
            if (!sn_buf_append_byte(out, '=')) return false;
        }
    }
    return true;
}

static bool read_asn1_int_padded32(const uint8_t *buf, size_t len, size_t *pos, uint8_t out32[32]) {
    if (*pos + 2U > len || buf[*pos] != 0x02) return false;
    (*pos)++;
    size_t ilen = buf[(*pos)++];
    if (ilen == 0 || *pos + ilen > len) return false;
    const uint8_t *p = buf + *pos;
    *pos += ilen;
    while (ilen > 32U && *p == 0x00) {
        p++;
        ilen--;
    }
    if (ilen > 32U) return false;
    memset(out32, 0, 32U);
    memcpy(out32 + (32U - ilen), p, ilen);
    return true;
}

bool sn_ecdsa_der_to_raw64(const uint8_t *der, size_t der_len, uint8_t raw64[64]) {
    if (!der || !raw64 || der_len < 8U || der[0] != 0x30) return false;
    size_t pos = 1U;
    size_t seq_len = der[pos++];
    if (seq_len & 0x80U) {
        size_t n = seq_len & 0x7fU;
        if (n == 0 || n > 2U || pos + n > der_len) return false;
        seq_len = 0;
        for (size_t i = 0; i < n; i++) seq_len = (seq_len << 8) | der[pos++];
    }
    if (pos + seq_len > der_len) return false;
    return read_asn1_int_padded32(der, pos + seq_len, &pos, raw64) &&
           read_asn1_int_padded32(der, pos + seq_len, &pos, raw64 + 32);
}
