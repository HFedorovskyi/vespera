<p align="center">
  <img src="assets/vespera-icon.png" width="96" height="96" alt="Vespera icon" />
</p>

<h1 align="center">Vespera</h1>

<p align="center">
  <strong>English</strong> &nbsp;·&nbsp; <a href="README.ru.md" lang="ru">Русский</a>
</p>

<p align="center">
  <a href="https://hfedorovskyi.github.io/antumbra/">Sileo / Zebra Repo</a> &nbsp;·&nbsp;
  <a href="https://github.com/HFedorovskyi/vespera/releases">Releases</a> &nbsp;·&nbsp;
  <a href="https://github.com/HFedorovskyi/vespera/issues">Issues</a> &nbsp;·&nbsp;
  <a href="LICENSE">License</a>
</p>

<p align="center">
  <sub>Rootless iOS 15–18 &nbsp;·&nbsp; <code>iphoneos-arm64</code> &nbsp;·&nbsp; ElleKit / Dopamine &nbsp;·&nbsp; <code>me.fedorovskyi.vespera</code></sub>
</p>

**Vespera** is an open-source rootless iOS tweak (with a standalone non-jailbroken `VesperaJailed.dylib` target) for testing and simulating in-app purchases locally across **StoreKit 1**, **StoreKit 2**, local **PKCS#7** receipts, **OpenSSL** validation, and common client purchase SDKs.

## Features (`Settings → Vespera`)

- **StoreKit 1 & StoreKit 2** — Intercepts product requests, purchase queues, and StoreKit 2 XPC/JWS transactions (including `AppTransaction` fallback) with `@try`/`@catch` guard hardening.
- **Local PKCS#7, `verifyReceipt` & OpenSSL** — Generates self-signed ECDSA P-256 certificates and DER-encoded receipts (`PKCS#7 SignedData`), hooks `SecTrust` / `OpenSSL` (`PKCS7_verify` / `X509_verify_cert`), and handles `RevenueCat`, `Adapty`, `Apphud`, `Qonversion`, `Glassfy`, `Superwall`, and `Purchasely` responses.
- **Per-App Overrides & Search** — Filter installed apps in **Target Applications**, configure per-app overrides, or enable **Global Mode**.
- **Optional Toggles & Recovery** — `0.00 Price Display`, `Sideloaded Products Fix`, `Stealth Mode`, `Debug Logging`, automatic startup **Crash-Loop Guard**, and one-tap **Maintenance** data reset.
- **Persistence & Sideload Support** — Saves simulated purchases and subscription entitlements per app container across relaunches, or builds standalone `VesperaJailed.dylib` (`Documents/vespera_jailed.plist`) for IPA injection.

## Requirements

- Rootless jailbreak (`iOS 15.0+`, `iphoneos-arm64`)
- **ElleKit**
- **PreferenceLoader** (for Settings UI)

## Architecture

- **`src/sn_asn1.c` / `src/sn_asn1.h`**: Pure C99 DER/ASN.1 encoder building StoreKit payloads (`PKCS#7 SignedData`) and ECDSA P-256 X.509 certificates.
- **`src/sn_sk1.m`**: StoreKit 1 hooks (`SKPaymentQueue`, `SKProductsRequest`, `SKReceiptRefreshRequest`, `SKPaymentTransaction`).
- **`src/sn_sk2.m`**: StoreKit 2 XPC proxy hooks generating ES256-signed JWS transactions.
- **`src/sn_receipt.m`**: Receipt backing (`vsp_receipt`), `SecTrust` hooks, `NSURLSession` / `NSURLProtocol` (`VSPURLProtocol`) interception, and per-container purchase persistence (`vsp_purchases.plist`).
- **`src/sn_rebind.c` / `src/sn_config.m`**: Mach-O pointer rebinding helpers, stealth guards, and preference loading.
- **`prefs/`**: PreferenceLoader bundle (`VesperaPrefs.bundle`).

## Build & Unit Tests

Build and run tests directly on device or with an iOS SDK toolchain:

```bash
bash scripts/build.sh 1.1.0 test    # Build and run C99 ASN.1 unit tests
bash scripts/build.sh 1.1.0 deb     # Run tests, compile dylib + prefs, and build .deb
bash scripts/build.sh 1.1.0 jailed  # Build standalone VesperaJailed.dylib for IPA sideloading
```

## License

Released under the [BSD 3-Clause License](LICENSE).
