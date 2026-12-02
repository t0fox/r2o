# Документация R2O

Пользовательские инструкции находятся в основном [README](../README.md). Здесь — технические документы, которые помогают сопровождать проект, разбирать регрессии и проверять изменения.

## Эксплуатация и обновления

| Документ | Назначение |
| --- | --- |
| [Службы роутера](../router/README.md) | Установка, диагностика, управление службами и удаление на OpenWrt/Keenetic. |
| [Менеджер обновлений](../crates/r2o-manager/README.md) | Формат подписанных выпусков и операции менеджера. |
| [Движок обновлений](update-engine.md) | Архитектура, совместимость, восстановление и результаты проверок. |
| [RuTracker](rutracker-router.md) | Миграция со старой реализации и очистка принадлежащих R2O настроек. |
| [Meta Protection](meta-protection.md) | Настройка, источники данных и восстановление. |
| [Свой Cloudflare Worker для Telegram](telegram-cloudflare/README.md) | Пошаговое создание Worker, скриншоты, готовый скрипт и настройка в панели. |

## Разработка и проверка

| Документ | Назначение |
| --- | --- |
| [Стенд QEMU](../scripts/qemu-platform/README.md) | Воспроизводимая платформенная приёмка. |
| [Приёмка OpenWrt и Keenetic](audit/router-platform-validation.md) | Результаты проверок, ограничения стенда и открытые вопросы. |
| [Физическая проверка Keenetic](audit/keenetic-offload-acceptance.md) | Приёмка аппаратного ускорения на реальных устройствах. |
| [Производительность Rust](audit/rust-engine-performance.md) | Замеры относительно указанного baseline и ограничения измерений. |
| [TLS без SNI](ip-only-tls-discovery.md) | Объём реализованного изменения, его границы и проверки. |
| [Системный DNS](audit/rust-engine-performance.md#очередь-http-и-источники-dns) | Источники данных, условия DNS Recovery и сценарии проверки. |
| [Тесты Geneva](../crates/r2o-controller/tests/fixtures/geneva/README.md) | Происхождение фикстур и запуск сетевой регрессии. |

## История аудитов

Детальные пофункциональные таблицы старого сравнения D2O и R2O и повторные аудиты исключены из текущего дерева: они относятся к фиксированным ранним ревизиям. Полные материалы остаются в [историческом снимке docs](https://github.com/t0fox/r2o/tree/752fd0fe2c3fc2efc6ff58e775bb92cb7e088253/docs).

Старые скрипты в `scripts/audit/` и `scripts/audit-header-inline-mapping.py`, которым нужны удалённые таблицы, следует запускать из рабочего дерева этой исторической ревизии (с соответствующими внешними исходниками и срезами). Например:

```sh
git worktree add --detach ../r2o-audit-history 752fd0fe2c3fc2efc6ff58e775bb92cb7e088253
```

Эти аудиты не заменяют проверку текущего кода, тестов и измерений.

[Контракт DNS D2O](https://github.com/t0fox/r2o/blob/debf0e8b54ab32dd1681fe4da201fecd109231b9/docs/audit/dns-services-contract.md) и
[исследование Geneva C](https://github.com/t0fox/r2o/blob/debf0e8b54ab32dd1681fe4da201fecd109231b9/docs/geneva-c-adoption.md)
доступны в истории проекта.

## Служебные файлы

- [Лицензии и происхождение стороннего кода](../THIRD_PARTY_NOTICES.md), включая `docs/licenses/`.
- `docs/installer/` — опубликованный веб-установщик; это не архив документации.
- `docs/cloudtips-qr.svg` — QR-код из основного README.
