# ProxyControl NEXT — Release Notes (4.0.0-rc.1)

## Состав Release Candidate

Portable ZIP: `artifacts\ProxyControl-NEXT-4.0.0-rc1-portable.zip` (+ `.sha256`):
- `app\ProxyControl.App.exe` — self-contained `.NET 10` WPF UI (Fluent Dark, RU/EN, 7 разделов, автозапуск локальных служб при отсутствии системных).
- `network-service\ProxyControl.Network.Service.exe` — self-contained `.NET 10` Windows Service / `--console` координатор политики, локального прокси, подписок, миграции и ядер Xray/sing-box.
- `firewall-service\ProxyControl.Firewall.Service.exe` — `.NET Framework 4.8` Windows Service / `--console`, подчинённый владелец WFP (`WfpNextIds`) и `HostsProtectionEngine`.
- `Register-Services.ps1` / `Cleanup-All.ps1` — регистрация обеих служб по явному согласию (`-ConfirmConsent`) и полная очистка служб.
- `LICENSE` (GPL-3.0) и `THIRD_PARTY_NOTICES.md`.

## Подтверждённые возможности (30 / 30 автоматических тестов)

- Единый каталог профилей (`SOCKS5`, `HTTP`, `HTTPS`, `VMess`, `VLESS`, `Trojan`, `Shadowsocks`) и импорт общих подписок по URL (`https://...`) с сохранением стабильных `ProfileId`.
- Генерация `ProxyOnly` (Xray + sing-box) и `TunOnly`/`Mixed` (sing-box с `ProxyControlNextTUN`, `strict_route`, self-bypass ядер и `final = "block"`).
- 10-уровневый движок политики ADR 0002, `PendingRestart` для Direct/Proxy, немедленный `Block overlay` (сохраняется при откате), `LAN-only` без обхода через loopback proxy, симулятор «Почему это решение?».
- Реальный локальный HTTP/SOCKS5 policy proxy (`LocalPolicyProxyServer`) без скрытого `Direct` fallback.
- Защита `hosts` (`FileSystemWatcher`, SHA-256 эталон, `NotifyOnly`/`RestoreBaseline`, атомарный `File.Replace`).
- Безопасный мигратор `ProxyControl 3.5.0` (`DryRun`, неизменяемый backup, `.bak` fallback, `Order`-конфликты).
- Безопасный `SafeUpdateManager` (SHA-256, защита от ZIP path traversal, backup/rollback).

## Известные ограничения и принятые риски (до финального GA)

1. **Секреты в файле политики:** по согласованному решению (ADR 0003) хранятся в незашифрованном JSON; при этом все логи, ошибки и экспорт диагностики маскируют секреты через `SecretSanitizer`.
2. **Изолированная Windows 11 VM приёмка:** реальные системные WFP BFE-фильтры (`--enable-wfp`), живой `sing-box.exe` TUN-адаптер и регистрация системных служб через `Register-Services.ps1 -ConfirmConsent` не запускались на основной системе разработчика (по политике безопасности `AGENTS.md`) и подлежат финальному прогону в чистой Windows 11 VM.
3. **Внешние бинари ядер (`xray.exe`, `sing-box.exe`):** не включены в репозиторий исходного кода; в VM подкладываются с проверкой SHA-256.
4. **Windows 10 21H2+:** не тестировалась на данном этапе (основная целевая платформа — Windows 11 x64).
