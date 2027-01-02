<p align="center">
  <img src="assets/vespera-icon.png" width="96" height="96" alt="Иконка Vespera" />
</p>

<h1 align="center">Vespera</h1>

<p align="center">
  <a href="README.md" lang="en">English</a> &nbsp;·&nbsp; <strong>Русский</strong>
</p>

<p align="center">
  <a href="https://hfedorovskyi.github.io/antumbra/">Репозиторий Sileo / Zebra</a> &nbsp;·&nbsp;
  <a href="https://github.com/HFedorovskyi/vespera/releases">Релизы</a> &nbsp;·&nbsp;
  <a href="https://github.com/HFedorovskyi/vespera/issues">Issues</a> &nbsp;·&nbsp;
  <a href="LICENSE">Лицензия</a>
</p>

<p align="center">
  <sub>Rootless iOS 15–18 &nbsp;·&nbsp; <code>iphoneos-arm64</code> &nbsp;·&nbsp; ElleKit / Dopamine &nbsp;·&nbsp; <code>me.fedorovskyi.vespera</code></sub>
</p>

**Vespera** — open-source rootless твик для iOS 15–18 (плюс автономная сборка `VesperaJailed.dylib` без джейлбрейка), локально эмулирующий **StoreKit 1**, **StoreKit 2**, чеки **PKCS#7**, проверку **OpenSSL** и клиентские SDK покупок.

## Возможности (`Настройки → Vespera`)

- **StoreKit 1 и StoreKit 2** — локальная обработка запросов продуктов, очередей покупок и XPC/JWS транзакций StoreKit 2 (включая `AppTransaction`) с защитой `@try`/`@catch`.
- **Локальный PKCS#7, `verifyReceipt` и OpenSSL** — генерация DER-чеков (`PKCS#7 SignedData`) с самоподписанными сертификатами ECDSA P-256, хуки `SecTrust` / `OpenSSL` (`PKCS7_verify` / `X509_verify_cert`) и эмуляция ответов `RevenueCat`, `Adapty`, `Apphud`, `Qonversion`, `Glassfy`, `Superwall` и `Purchasely`.
- **Поиск и настройки по приложениям** — поиск в **Target Applications**, индивидуальные оверрайды на приложение или **Global Mode**.
- **Опции и восстановление** — `0.00 Price Display`, `Sideloaded Products Fix`, `Stealth Mode`, `Debug Logging`, авто-защита от краш-лупов при старте (**Crash-Loop Guard**) и сброс данных в разделе **Maintenance**.
- **Сохранение и Sideload** — сохранение активных покупок и подписок внутри контейнера приложения между перезапусками, а также сборка `VesperaJailed.dylib` (`Documents/vespera_jailed.plist`) для вшивания в IPA.

## Требования

- Rootless джейлбрейк (`iOS 15.0+`, `iphoneos-arm64`)
- **ElleKit**
- **PreferenceLoader** (для настроек)

## Сборка и тесты

Сборка и запуск тестов напрямую на устройстве или с iOS SDK:

```bash
bash scripts/build.sh 1.1.0 test    # Сборка и запуск C99 ASN.1 юнит-тестов
bash scripts/build.sh 1.1.0 deb     # Тесты, сборка dylib + prefs и упаковка .deb
bash scripts/build.sh 1.1.0 jailed  # Автономный VesperaJailed.dylib для вшивания в IPA
```

## Лицензия

Распространяется под лицензией [BSD 3-Clause](LICENSE).
