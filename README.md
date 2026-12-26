<p align="center">
  <img src="assets/vespera-icon.jpg" width="160" alt="Vespera icon" />
</p>

<h1 align="center">Vespera</h1>

<p align="center">
  Rootless iOS (arm64, iOS 15+) StoreKit 1/2, PKCS#7 receipt, and client purchase-SDK simulation tweak built for ElleKit.
</p>

## Architecture

- **`src/sn_asn1.c` / `src/sn_asn1.h`**: Pure C99 DER/ASN.1 encoder generating local StoreKit receipts (`PKCS#7 SignedData`) and self-signed ECDSA P-256 certificates (`X.509`).
- **`src/sn_sk1.m`**: StoreKit 1 (`SKPaymentQueue`, `SKProductsRequest`, `SKReceiptRefreshRequest`, `SKPaymentTransaction`) hooks and transaction observer synthesis.
- **`src/sn_sk2.m`**: StoreKit 2 XPC service proxy hooks (`SKServiceBroker` -> `processPayment:forClient:paymentDelegate:reply:`, `finishPaymentWithIdentifier:reply:`, `xcodeTestCertificatesWithReply:`) generating signed ES256 JWS transactions.
- **`src/sn_receipt.m`**:
  - `NSBundle.appStoreReceiptURL` backing (`Library/Application Support/StoreKit/vsp_receipt`) and `SecTrust` validation hooks for generated certificates.
  - `NSURLSession` swizzles + `VSPURLProtocol` (`NSURLProtocol` / `NSURLSessionConfiguration.protocolClasses`) intercepting `/verifyReceipt` (including Swift async `URLSession.data(for:delegate:)`) and Adapty validation/profile sync endpoints.
  - Per-container purchase persistence (`Library/Application Support/StoreKit/vsp_purchases.plist`) preserving active SKUs, subscription flags, transaction IDs, and access-level mappings across relaunches.
- **`src/sn_rebind.c` / `src/sn_config.m`**: Mach-O GOT rebinding helpers, runtime stealth guards, and preference loading (`VesperaPrefs`).
- **`prefs/`**: PreferenceLoader bundle (`VesperaPrefs.bundle`).

## Build & Unit Tests

Build and package directly on device (or with Theos toolchain):

```bash
bash scripts/build.sh 1.0.22 test   # Compile and run ASN.1 unit tests
bash scripts/build.sh 1.0.22 deb    # Run tests, build dylib + prefs, and package .deb
```
