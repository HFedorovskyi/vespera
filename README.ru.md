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

**Vespera** — open-source rootless твик для iOS 15–18, локально эмулирующий **StoreKit 1**, **StoreKit 2**, чеки **PKCS#7** и клиентские SDK покупок.

## Возможности (`Настройки → Vespera`)

- **StoreKit 1 и StoreKit 2** — локальная обработка запросов продуктов, очередей покупок и XPC/JWS транзакций StoreKit 2.
- **Локальный PKCS#7 и `verifyReceipt`** — генерация DER-чеков (`PKCS#7 SignedData`) с самоподписанными сертификатами ECDSA P-256 и перехват локальной валидации / клиентских SDK покупок.
- **Выборочный или глобальный режим** — выбор конкретных приложений в **Target Applications** или **Global Mode**.
- **Дополнительные опции** — `0.00 Price Display`, `Sideloaded Products Fix`, `Stealth Mode`, `Debug Logging`.
- **Сохранение покупок** — сохранение активных покупок и подписок внутри контейнера приложения между перезапусками.

## Требования

- Rootless джейлбрейк (`iOS 15.0+`, `iphoneos-arm64`)
- **ElleKit**
- **PreferenceLoader** (для настроек)

## Сборка и тесты

Сборка и запуск тестов напрямую на устройстве или с iOS SDK:

```bash
bash scripts/build.sh 1.0.26 test   # Сборка и запуск C99 ASN.1 юнит-тестов
bash scripts/build.sh 1.0.26 deb    # Тесты, сборка dylib + prefs и упаковка .deb
```

## Лицензия

Распространяется под лицензией [BSD 3-Clause](LICENSE).
