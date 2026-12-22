# Матрица поддержки протоколов v2rayN

> Заполнено по v2rayN SHA `19d16763ac30fed73aa18338a92a9bc53c773996` (пути относительно корня репозитория `v2rayN/`).
>
> Обязательность протокола не означает автоматическую поддержку всех transport/security-вариантов. Каждый заявленный вариант имеет parser/config evidence и unit test evidence из `ServiceLib.Tests` (315/315 пройдены в baseline).

## Основные протоколы

| Протокол | Parser/share link evidence | Config generator + core | Transport/security варианты в baseline | Unit test evidence | E2E вариант для переноса | Статус |
|---|---|---|---|---|---|---|
| **VMess** | `v2rayN/ServiceLib/Handler/Fmt/VmessFmt.cs:5-18` (`Resolve`), `20-79` (`ToUri`), `81-150` (`ResolveVmess` — base64 JSON), `152-181` (`ResolveStdVmess` — `vmess://uuid@host:port`); `BaseFmt.cs:20-296` | **Xray:** `V2rayOutboundService.cs:75-93, 231-739`; **sing-box:** `SingboxOutboundService.cs:113-129, 405-612` | Шифры (`Global.cs:270-277`): `aes-128-gcm`, `chacha20-poly1305`, `auto`, `none`, `zero`. **Xray transports:** `raw`/`tcp` (HTTP header), `kcp` (`mkcp-legacy`), `ws`, `httpupgrade`, `xhttp` (`auto`/`packet-up`/`stream-up`/`stream-one`), `grpc` (`gun`/`multi`), `xdrive` (`quic` запрещён: `CoreConfigV2rayService.cs:25-29`). **sing-box transports:** `raw`/`tcp` (HTTP header → `http`), `ws` (early data `ed`/`eh`), `httpupgrade`, `grpc` (`kcp`/`xhttp`/`xdrive` запрещены: `CoreConfigSingboxService.cs:24-28`, `NodeValidator.cs:16-17,60-66`). **Security:** `tls` (uTLS, ALPN, ECH, cert pin `pcs`, `vcn`), `reality`, `none`. | `VmessFmtTests.cs:9-49` (6 стандартных URI, fallback `auto`, roundtrip); `FmtHandlerTests.cs:45-55`; `CoreConfigV2rayOutboundTests.cs:6-22`; `CoreConfigV2rayTransportTests.cs:5-103` (KCP, ECH, raw HTTP); `CoreConfigSingboxOutboundTests.cs:6-23`; `CoreConfigSingboxTransportTests.cs:64-87` (WS `ed=2048`) | `VMess + raw/ws + TLS` (Xray и sing-box) в `ProxyOnly` и `TunOnly` (тикет `PCN-030+`) | Подтверждено (baseline) |
| **VLESS** | `v2rayN/ServiceLib/Handler/Fmt/VLESSFmt.cs:5-35` (`Resolve`), `37-59` (`ToUri`); `BaseFmt.cs:20-296` | **Xray:** `V2rayOutboundService.cs:147-165, 256-739`; **sing-box:** `SingboxOutboundService.cs:205-223, 405-612` | Flows (`Global.cs:326-331`): `""`, `xtls-rprx-vision`, `xtls-rprx-vision-udp443` (в sing-box нормализуется к `xtls-rprx-vision` в `SingboxOutboundService.cs:211-214`). Transports: те же, что у VMess для Xray и sing-box. **Security:** `tls`, `reality` (Xray: `serverName`, `fingerprint`, `publicKey`, `shortId`, `spiderX`, `mldsa65Verify` в `V2rayOutboundService.cs:364-380`; sing-box: `public_key`, `short_id`, `utls`, `insecure=false` в `SingboxOutboundService.cs:487-496`; sing-box не поддерживает `spiderX`, `mldsa65Verify` и non-`none` `VlessEncryption`), `none`. | `FmtHandlerTests.cs:57-67` (roundtrip); `CoreConfigV2rayTransportTests.cs:106-158` (Reality fragment); `NodeValidatorTests.cs:5-26` (sing-box reject `kcp`/`xhttp`/`xdrive`, pass `ws`, Xray pass `xdrive`) | `VLESS + raw + REALITY (xtls-rprx-vision)` и `VLESS + ws + TLS` (Xray и sing-box) | Подтверждено (baseline) |
| **Trojan** | `v2rayN/ServiceLib/Handler/Fmt/TrojanFmt.cs:5-35` (`Resolve`, поддерживает `allowInsecure=1` и `insecure=1`), `37-56` (`ToUri`); `BaseFmt.cs:20-296` | **Xray:** `V2rayOutboundService.cs:166-177, 256-739` (Mux отключён); **sing-box:** `SingboxOutboundService.cs:224-231, 405-612` | Transports: те же, что у VMess/VLESS через `BaseFmt.ResolveUriQuery`. **Security:** `tls` (основной), `reality`, `none`. При дедупликации (`ConfigDbHandler.cs:1078`) `StreamSecurity` для Trojan игнорируется. | `FmtHandlerTests.cs:93-108` (roundtrip + `allowInsecure`/`insecure`), `236-249` (encoded ASCII/Unicode credentials) | `Trojan + raw/ws + TLS` (Xray и sing-box) | Подтверждено (baseline) |
| **Shadowsocks** | `v2rayN/ServiceLib/Handler/Fmt/ShadowsocksFmt.cs:5-24` (`Resolve`), `26-104` (`ToUri`), `109-142` (`ResolveSSLegacy`), `144-279` (`ResolveSip002` + SS-2022 plain userinfo + `obfs-local`/`v2ray-plugin`), `281-312` (`ResolveSip008`) | **Xray:** `V2rayOutboundService.cs:94-108` (Mux отключён, `uot`); **sing-box:** `SingboxOutboundService.cs:130-183` (`udp_over_tcp`, `obfs-local`/`v2ray-plugin`, `FillOutboundTls` пропускает SS в `436-439`) | **Xray шифры** (`Global.cs:289-302`): `aes-256-gcm`, `aes-128-gcm`, `chacha20-poly1305`, `chacha20-ietf-poly1305`, `xchacha20-poly1305`, `xchacha20-ietf-poly1305`, `none`, `plain`, `2022-blake3-*`. **sing-box шифры** (`Global.cs:304-324`): AEAD, `2022-blake3-*`, `aes-*-ctr/cfb`, `rc4-md5`, `chacha20-ietf`, `xchacha20`. **Ограничение baseline:** `NodeValidator.cs:102-105` проверяет метод по `SsSecuritiesInSingbox` независимо от ядра; sing-box разрешает только `raw`/`ws` (`NodeValidator.cs:22-23,189-193`); `v2ray-plugin` с `mux > 0` отклоняется (`ShadowsocksFmt.cs:267-275`). | `ShadowsocksFmtTests.cs:5-35` (SIP008 object/array), `38-50` (SS-2022 plain userinfo); `FmtHandlerTests.cs:69-79`; `ShareUriQueryTests.cs:48-60` (SIP002 `obfs-local`) | `Shadowsocks (AEAD + 2022-blake3) + raw` и `SIP002/SIP008` (Xray и sing-box) | Подтверждено (baseline) |

## Дополнительно проверено

| Область | Evidence (v2rayN SHA `19d16763ac30fed73aa18338a92a9bc53c773996`) | Решение для ProxyControl NEXT |
|---|---|---|
| Subscription formats | `ConfigDbHandler.cs:1853-1955` (`AddBatchServers`): 1) Base64/plain list (`1868-1879` → `AddBatchServersCommon` `1390-1521`); 2) SIP008 JSON (`1881-1884` → `ShadowsocksFmt.ResolveSip008`); 3) WireGuard INI (`1887-1890`); 4) `v2rayn://` (`1893-1916`); 5) Custom JSON/YAML (`1919-1922` → `AddBatchServers4Custom` `1532-1724`, HTML guard `1579-1582`). Внешний subconverter: `SubscriptionHandler.cs:218-235`. | Перенести Base64/plain URI list и SIP008 для 4 обязательных протоколов; строгий HTML/malformed guard. WireGuard, custom YAML/Clash, внешний subconverter — вне обязательного объёма v1. |
| Base64/list formats | `ConfigDbHandler.cs:1390-1521` (`AddBatchServersCommon`, декодирование Base64, построчный разбор через `FmtHandler.ResolveConfig`, regex `Filter`, опциональный DNS pre-resolve `1433-1478`). | Адаптировать чистый парсер во временную структуру без записи в основную политику до валидации (тикет `PCN-040`). |
| YAML-related formats | `ClashFmt.cs:5-21` (Clash YAML сохраняется как custom config с `ECoreType.mihomo`); `ConfigDbHandler.cs:1585` (Hysteria2 YAML). | Out of scope (Mihomo и Hysteria2 исключены планом). |
| QR/clipboard import | `QRCodeUtils.cs:10-124` (`QRCoder` + `ZXing.SkiaSharp`); `MainWindowViewModel.cs:473-548` (`AddServerViaClipboardAsync`, `ScanScreenResult`, `ScanImageResult` → `AddBatchServers`). | Clipboard URI import входит в `PCN-030`/`PCN-040`; QR-сканер опционален, не тянуть лишние зависимости без отдельного тикета. |
| Xray config generation | `CoreConfigHandler.cs:10-42`, `CoreConfigV2rayService.cs`, `V2rayOutboundService.cs`, `V2rayInboundService.cs`, `V2rayDnsService.cs`, `V2rayRoutingService.cs`. | Адаптировать только outbound/inbound/routing/DNS для 4 протоколов под единую модель политики ProxyControl NEXT; `ProxyControl.Network.Service` — единственный владелец. |
| sing-box config generation | `CoreConfigSingboxService.cs`, `SingboxOutboundService.cs`, `SingboxInboundService.cs`, `SingboxDnsService.cs`, `SingboxRoutingService.cs`, `SingboxRulesetService.cs`. | Использовать для 4 протоколов и **единственного** владельца TUN (ADR 0001). |
| Config validation commands | **В baseline CLI-валидация отсутствует:** `NodeValidator.cs:25-196` проверяет модель статически, далее `CoreManager.cs:380-385` проверяет `HasExited` через 100 мс. Ни `xray run -test -c`, ни `sing-box check -c` в v2rayN не вызываются. | В ProxyControl NEXT (раздел 13.2 плана) **добавить** явный шаг штатной проверки конфигов (`xray run -test -c` / `sing-box check -c`) во временной области до активации generation. |
| DNS config generation | **Xray:** `V2rayDnsService.cs:5-605` (Direct/Remote/Bootstrap DNS, `fakedns`, `BlockAAAAQuery` → `UseIPv4`, `ServeStale`). **sing-box:** `SingboxDnsService.cs:5-720` (`local-local`, `direct-dns`, `remote-dns` с `detour="proxy"`, `fake-dns`, `BlockAAAAQuery` type 28). | Согласовать с собственным DNS-прокси/DoH/TTL-cache/IPv4-only ProxyControl, чтобы исключить петли DNS собственных ядер (раздел 10.6). |
| TUN config generation | **sing-box:** `SingboxInboundService.cs:54-85` (`interface_name="singbox_tun"`, `mtu`, `auto_route`, `strict_route`, `stack`, `dns_mode`, `route_exclude_address`); `SingboxRoutingService.cs:35-113` (self-TUN drop, `process_path` bypass для ядер). **Xray:** `V2rayInboundService.cs:56-142` (`xray_tun`, `autoSystemWfpBlockLeak`). | По ADR 0001 **только sing-box** владеет TUN. Xray TUN не использовать. Self-bypass ядер оформлять явными узкими правилами без скрытого allow-all. |
| Routing config generation | **Xray:** `V2rayRoutingService.cs:5-238` (`field` rules по `domain`/`ip`/`process`/port). **sing-box:** `SingboxRoutingService.cs:5-626` (`sniff`, `hijack-dns`, `domain`/`full`/`keyword`/`regexp`, `ip_cidr`, `process_name`/`process_path` с `.exe`), `SingboxRulesetService.cs:5-132`. | Компилировать из единого `ProxyControl.Policy` с сохранением приоритетов ADR 0002 (включая асимметрию global `Block` и `PendingRestart`/`Block overlay`). |
| Core process lifecycle | `CoreManager.cs:6-405`, `ProcessService.cs:3-180`: `LoadCore` → `CoreStop` → 100ms → remove stale TUN → `CoreStart` → `WaitForProxyPort` (SOCKS5 probe 5s, `245-312`) → `WindowsJobService` (`391-402`). | Перенести в `ProxyControl.Network.Service` с `WindowsJobObject` (гарантированное завершение дочерних ядер), проверкой готовности порта и отслеживанием аварийного завершения. |
| Error and log propagation | `ProcessService.cs:119-143` (stdout/stderr UTF-8) → `NoticeManager.cs:17-61`; файлы логов: `V2rayLogService.cs:5-27`, `SingboxLogService.cs:5-38`, `Logging.cs:7-55` (NLog). | Пробрасывать через `ProxyControl.Diagnostics` с correlation ID и обязательным masking секретов (пароли, UUID, ключи, токены, query-параметры). |
| Core download/update and hashes | `CoreInfoManager.cs:150-173` (Xray), `219-239` (sing-box); `UpdateService.cs:56-112,165-364`. **Хэши/подписи в baseline не проверяются** (`Utils.GetFileHash` — только MD5, для ядер не используется). | В ProxyControl NEXT (раздел 20) **обязательно** добавить проверку SHA-256/подписи, временную проверку, backup и откат (тикет `PCN-110`). |
| Subscription update failure semantics | `SubscriptionHandler.cs:11-121`: ошибка одной подписки не роняет остальные; `ConfigDbHandler.cs:1924-1927` удаляет старые `IsSub` только при `counter > 0`. Тест: `ConfigHandlerCustomSubscriptionTests.cs:48-74`. | Сохранить и усилить: парсинг + валидация во временную структуру; при ошибке прежний набор не удаляется. |
| Duplicate/stable server identity | **Риск baseline:** `ConfigDbHandler.cs:1016-1020` генерирует новый случайный `IndexId` при каждом обновлении подписки, затем пытается восстановить выбранный сервер эвристикой `FindMatchedProfileItem` (`1106-1171`). Дедупликация: `DedupServerList` (`945-980`). | В ProxyControl NEXT правила ссылаются на стабильный `profileId` (раздел 16). При обновлении подписки сохранять стабильный `profileId` по детерминированному ключу (subscriptionId + stable server key), а при удалении используемого профиля создавать конфликт + `Block` затронутой области. |

## Детализация по каждому протоколу (sanitized baseline evidence)

### 1. VMess
- **Sanitized test input:** `vmess://00000000-0000-0000-0000-000000000001@example.invalid:443?encryption=auto&security=tls&type=ws&host=cdn.example.invalid&path=%2Fws#TestVMess`
- **Parser source & SHA:** `v2rayN/ServiceLib/Handler/Fmt/VmessFmt.cs` (`19d16763ac30fed73aa18338a92a9bc53c773996`)
- **Generated outbound fragment (sanitized):**
  - Xray: `{ "protocol": "vmess", "settings": { "vnext": [{ "address": "example.invalid", "port": 443, "users": [{ "id": "<UUID>", "security": "auto" }] }] }, "streamSettings": { "network": "ws", "security": "tls" } }`
  - sing-box: `{ "type": "vmess", "server": "example.invalid", "server_port": 443, "uuid": "<UUID>", "security": "auto", "tls": { "enabled": true }, "transport": { "type": "ws" } }`
- **Требуемое ядро:** Xray-core или sing-box (актуальные версии фиксируются в `PCN-030`).
- **TCP/UDP:** TCP и UDP (через mixed/SOCKS5 inbound и `network = "tcp,udp"` / TUN).
- **Security / Transport:** TLS (uTLS/ALPN/ECH), REALITY, none; Xray (`raw`/`ws`/`grpc`/`httpupgrade`/`xhttp`/`kcp`/`xdrive`), sing-box (`raw`/`ws`/`grpc`/`httpupgrade`).
- **Domain/process rules и ограничения:** доменные и процессные правила работают в обоих ядрах; `NodeValidator` требует валидный GUID для UUID (`NodeValidator.cs:85-88`). В TUN (sing-box) `kcp`/`xhttp`/`xdrive` недоступны.
- **Unit tests:** `VmessFmtTests.cs`, `FmtHandlerTests.cs:45-55`, `CoreConfigV2rayOutboundTests.cs`, `CoreConfigSingboxOutboundTests.cs`, `CoreConfigSingboxTransportTests.cs:64-87`.

### 2. VLESS
- **Sanitized test input:** `vless://00000000-0000-0000-0000-000000000002@example.invalid:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=example.invalid&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01020304&type=tcp#TestVLESS`
- **Parser source & SHA:** `v2rayN/ServiceLib/Handler/Fmt/VLESSFmt.cs` (`19d16763ac30fed73aa18338a92a9bc53c773996`)
- **Generated outbound fragment (sanitized):**
  - Xray: `{ "protocol": "vless", "settings": { "vnext": [{ "address": "example.invalid", "port": 443, "users": [{ "id": "<UUID>", "encryption": "none", "flow": "xtls-rprx-vision" }] }] }, "streamSettings": { "network": "raw", "security": "reality", "realitySettings": { "publicKey": "<PBK>", "shortId": "<SID>" } } }`
  - sing-box: `{ "type": "vless", "server": "example.invalid", "server_port": 443, "uuid": "<UUID>", "flow": "xtls-rprx-vision", "packet_encoding": "xudp", "tls": { "enabled": true, "reality": { "enabled": true, "public_key": "<PBK>", "short_id": "<SID>" } } }`
- **Требуемое ядро:** Xray-core или sing-box.
- **TCP/UDP:** TCP и UDP (в sing-box `packet_encoding = "xudp"`).
- **Security / Transport:** TLS, REALITY (`pbk` обязателен в `NodeValidator.cs:150-153`), none; flow `xtls-rprx-vision` (в Xray отключает TCP Mux при наличии `flow`).
- **Domain/process rules и ограничения:** sing-box не поддерживает `spiderX`, `mldsa65Verify`, non-`none` `VlessEncryption`, а также `kcp`/`xhttp`/`xdrive`.
- **Unit tests:** `FmtHandlerTests.cs:57-67`, `CoreConfigV2rayTransportTests.cs:106-158`, `NodeValidatorTests.cs:5-26`.

### 3. Trojan
- **Sanitized test input:** `trojan://redacted-password@example.invalid:443?security=tls&sni=example.invalid&type=tcp#TestTrojan`
- **Parser source & SHA:** `v2rayN/ServiceLib/Handler/Fmt/TrojanFmt.cs` (`19d16763ac30fed73aa18338a92a9bc53c773996`)
- **Generated outbound fragment (sanitized):**
  - Xray: `{ "protocol": "trojan", "settings": { "servers": [{ "address": "example.invalid", "port": 443, "password": "<PASSWORD>" }] }, "streamSettings": { "network": "raw", "security": "tls" } }`
  - sing-box: `{ "type": "trojan", "server": "example.invalid", "server_port": 443, "password": "<PASSWORD>", "tls": { "enabled": true } }`
- **Требуемое ядро:** Xray-core или sing-box.
- **TCP/UDP:** TCP и UDP.
- **Security / Transport:** TLS (основной), REALITY, none; те же транспорты, что у VMess/VLESS.
- **Domain/process rules и ограничения:** в Xray Mux для Trojan отключён (`V2rayOutboundService.cs:175`). `allowInsecure=1` и `insecure=1` оба распознаются при импорте.
- **Unit tests:** `FmtHandlerTests.cs:93-108, 236-249`.

### 4. Shadowsocks
- **Sanitized test input:** `ss://YWVzLTI1Ni1nY206cmVkYWN0ZWQtcGFzc3dvcmQ=@example.invalid:8388#TestSS` (и SS-2022 plain userinfo `ss://2022-blake3-aes-128-gcm:<KEY>@example.invalid:8388#TestSS2022`)
- **Parser source & SHA:** `v2rayN/ServiceLib/Handler/Fmt/ShadowsocksFmt.cs` (`19d16763ac30fed73aa18338a92a9bc53c773996`)
- **Generated outbound fragment (sanitized):**
  - Xray: `{ "protocol": "shadowsocks", "settings": { "servers": [{ "address": "example.invalid", "port": 8388, "method": "aes-256-gcm", "password": "<PASSWORD>", "uot": false }] } }`
  - sing-box: `{ "type": "shadowsocks", "server": "example.invalid", "server_port": 8388, "method": "aes-256-gcm", "password": "<PASSWORD>" }`
- **Требуемое ядро:** Xray-core или sing-box.
- **TCP/UDP:** TCP и UDP, включая UDP-over-TCP (`uot` / `udp_over_tcp`).
- **Security / Transport:** AEAD и SS-2022 (`2022-blake3-*`); плагины `obfs-local` (HTTP) и `v2ray-plugin` (WS/TLS, `mux=0`).
- **Domain/process rules и ограничения:** в sing-box разрешены только `raw` и `ws` (`NodeValidator.cs:22-23,189-193`), TLS вне плагина пропускается (`SingboxOutboundService.cs:436-439`). Дефект baseline: `NodeValidator.cs:102-105` проверяет метод по списку sing-box даже для Xray.
- **Unit tests:** `ShadowsocksFmtTests.cs:5-50`, `FmtHandlerTests.cs:69-79`, `ShareUriQueryTests.cs:48-60`.

## Out of scope

Mihomo и другие ядра помимо Xray/sing-box, custom JSON как обязательный сценарий, Clash/Hysteria2 YAML, WireGuard, цепочки, fallback-группы и автовыбор не добавляются из-за наличия кода в v2rayN.
