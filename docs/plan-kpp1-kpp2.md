# План реализации: Строгое разделение КПП 1 → КПП 2, исправление `ProxyOnly`/`TunOnly`, определение `Unknown`-процессов и UI FireWall

**Статус:** Утверждён пользователем  
**Спецификация:** [spec-checkpoint-separation-kpp1-kpp2.md](file:///d:/Antigravity%20projects/ProxyControl%20NEXT/ProxyControl/docs/spec-checkpoint-separation-kpp1-kpp2.md)

---

## Goal Description

Цель — реализовать спецификацию строгого разделения двух контуров (**КПП 1: FireWall → КПП 2: Proxy**):
1. Разделить контроль доступа (КПП 1: FireWall) и маршрутизацию трафика (КПП 2: Proxy) на два независимых последовательных этапа и два раздельных списка правил в схеме политики.
2. Устранить живой баг, при котором в режиме FireWall `Normal` и транспортах `ProxyOnly` / `TunOnly` не работает трафик `Direct` / `WhiteList` (`ERR_TUNNEL_CONNECTION_FAILED`), тогда как в `Mixed` всё работает.
3. Устранить первопричины определения процессов как `Unknown` (сохранив `UnknownPidFailClosed` в `Normal` для реально неопределённых процессов).
4. Реализовать ручной односторонний импорт `Proxy → FireWall`, модальное окно с редактируемым пресетом в Мониторе FireWall и починить вёрстку кнопок на экранах FireWall / Правил.

```mermaid
flowchart LR
    T["Соединение (App, Destination, Zone)"] --> K1{"КПП 1: FireWall\n(ProtectionMode + FirewallRules)"}
    K1 -- "Block" --> B1["Блокировка (WFP / 403)\nКПП 2 не запускается"]
    K1 -- "Allow / LanOnly\n(или Firewall = Disabled)" --> K2{"КПП 2: Proxy\n(ProxyRules + BlackList/WhiteList)"}
    K2 -- "Direct / LanOnly" --> D["Прямой выход (Direct)"]
    K2 -- "Proxy(profileId)" --> P["Через выбранный Proxy"]
    K2 -- "Block (Proxy)" --> B2["Блокировка на уровне Proxy"]
```

---

## Approved Architectural Decisions

1. **Изоляция КПП 1 и КПП 2 в коде (Вариант A):**
   - Выделяются два независимых оценщика: `FirewallEvaluator` (КПП 1) и `ProxyEvaluator` (КПП 2), объединённых тонким оркестратором `PolicyEvaluator` (сначала КПП 1, затем при `Allow` — КПП 2).
   - Рефакторинг выполняется поэтапно через существующие тесты и контракты, чтобы не сломать текущее поведение симулятора, расписаний, `BlockOverlay` и IPC.

2. **Двухэтапная компиляция для `ProxyOnly`, `TunOnly` и `Mixed` (Вариант A):**
   - **WFP (`FirewallPlanBuilder` — только КПП 1):** не читает `ListMode`, `ProxyRules` и `policy.Apps`.
   - **Условие для `ProxyOnly` + `Normal`:** узкий loopback к `127.0.0.1:LocalProxyPort` / `[::1]:LocalProxyPort` и `127.0.0.1:LocalDnsPort` в WFP открывается **исключительно** для приложений, у которых есть хотя бы одно активное `Allow`-правило **в самом FireWall (КПП 1)** (ни в коем случае не по правилам Proxy).
   - **`TunOnly` / `Mixed` (`CorePolicyCompilationHelper` → `sing-box` / `Xray`):** сначала применяются ограничения КПП 1 (и `final = "block"` в `Normal` для неразрешённых КПП 1 приложений), а для разрешённых КПП 1 приложений управление передаётся правилам КПП 2 (`App + domain` → `Global Block` → `App + *` → `Global Direct/Proxy` → `BlackList`/`WhiteList` default), чтобы FireWall `Allow *` не перебивал Proxy-правила и не ломал `Direct`/`WhiteList`.

3. **Исправление определения процессов (`Unknown`) (Вариант A):**
   - `SystemProxyHelper.GetPidByPortAsync` / `BuildTcpTableSnapshot`: поиск PID по таблицам **IPv4 (`AF_INET`) и IPv6 (`AF_INET6`)** (включая `::ffff:127.0.0.1`) + быстрый повтор при гонке коротких сокетов.
   - `ProcessMonitorService`: fallback через нативный `NtQuerySystemInformation(SystemProcessIdInformation)` для защищённых/системных процессов, где `OpenProcess` / `MainModule` недоступны.
   - `RealWfpEnforcer`: корректная нормализация `AppId` из WFP-событий (`\Device\HarddiskVolume...` → DOS-путь, системные процессы).
   - `UnknownPidFailClosed` в режиме `Normal` сохраняется, с подробным логированием причины сбоя определения.

4. **Раздельное хранение правил КПП 1 и КПП 2 в `PolicyDocument` (Вариант B + обратная совместимость):**
   - В `PolicyDocument` вводятся два явных списка: `FirewallRules` (КПП 1) и `ProxyRules` (КПП 2), вместо смешивания всех правил в одном `Rules`.
   - При десериализации старых политик (где есть только legacy `Rules`) и в миграторе выполняется автоматическая одноразовая раскладка:
     - `fw-*`, `Origin == Firewall` и legacy `monitor-*` (включая `monitor-*` с `Action == Proxy`, который становится `Allow` в КПП 1) → `FirewallRules`.
     - `ui-*`, `Origin == Proxy` → `ProxyRules`.
   - Все IPC-DTO, `UiPolicySynchronizer`, тесты и сериализаторы обновляются согласованно без потери совместимости со старыми файлами.

---

## Proposed Changes

### 1. Policy Domain, Schema & Evaluators (КПП 1 → КПП 2)

#### [MODIFY] PolicyModels / PolicyRuleClassifier (`src/ProxyControl.Domain/`)
- Разделить хранение в `PolicyDocument` на `FirewallRules` и `ProxyRules` (с сохранением fallback/миграции из legacy `Rules` при чтении старого JSON).
- Обновить `ProxyControlMigrator` (`src/ProxyControl.Migrations/`) для корректного переноса старых правил и `monitor-*` (`Action = Proxy` → `Allow` в `FirewallRules`).

#### [NEW / MODIFY] FirewallEvaluator, ProxyEvaluator, PolicyEvaluator (`src/ProxyControl.Policy/`)
- Реализовать `FirewallEvaluator` (КПП 1): проверяет только `ProtectionMode`, `FirewallRules`, `Firewall`-`BlockOverlays`, essential-правила и системные исключения. Возвращает `Allow` (`LanOnly` если задано) или `Block`.
- Реализовать `ProxyEvaluator` (КПП 2): запускается только после `Allow` от КПП 1 (или при `ProtectionMode == Disabled`). Проверяет `ProxyRules`, `Proxy`-`BlockOverlays`, `Apps`, `GlobalDefaultRoute` и `ListMode` (`BlackList → Proxy`, `WhiteList → Direct`).
- `PolicyEvaluator` оркестрирует `FirewallEvaluator → ProxyEvaluator` и отдаёт расширенный результат для симулятора (вердикт каждого КПП).

---

### 2. WFP Plan Builder & Core Compilation (`ProxyOnly`, `TunOnly`, `Mixed`)

#### [MODIFY] FirewallPlanBuilder (`src/ProxyControl.Network.Service/`)
- Перевести на чтение **только** `FirewallRules` (полностью убрать чтение `ListMode`, `ProxyRules` и `Apps`).
- В `ProxyOnly` + `Normal`: если у приложения есть хотя бы одно активное `Allow`-правило в `FirewallRules` (КПП 1), разрешать в WFP только loopback на `LocalProxyPort` и `LocalDnsPort` (без прямого `Allow *` в интернет).

#### [MODIFY] CorePolicyCompilationHelper, SingBoxConfigGenerator, XrayConfigGenerator (`src/ProxyControl.Cores/`)
- Разделить компиляцию правил ядра на блоки КПП 1 (`FirewallRules`) и КПП 2 (`ProxyRules`, `Apps`, `ListMode`).
- Обеспечить единую работу `Direct` и `WhiteList` в `TunOnly`, `Mixed` и `ProxyOnly` при `Normal`, сохранив `final = "block"` для приложений без разрешения КПП 1.
- При `ProtectionMode == Disabled` пропускать этап КПП 1 и применять только правила КПП 2.

---

### 3. Local Proxy & Process Identification (`Unknown` Fix)

#### [MODIFY] SystemProxyHelper (`ProxyControl/Services/`)
- Расширить `GetPidByPortAsync` / `BuildTcpTableSnapshot` на одновременное чтение таблиц TCP IPv4 (`AF_INET`) и IPv6 (`AF_INET6`) и сопоставление `::ffff:127.0.0.1` / `[::1]` / `127.0.0.1` + быстрый ретрай при промахе на короткоживущих сокетах.

#### [MODIFY] ProcessMonitorService & TcpProxyService (`ProxyControl/Services/`)
- Добавить нативный fallback `NtQuerySystemInformation(SystemProcessIdInformation)` при невозможности получить путь через `OpenProcess` / `MainModule`.
- Сохранить `UnknownPidFailClosed` в `Normal` и добавить детальную диагностику причины в лог.
- В `TcpProxyService` прогонять запрос строго через `FirewallEvaluator` (КПП 1) → `ProxyEvaluator` (КПП 2).

#### [MODIFY] RealWfpEnforcer (`src/ProxyControl.Firewall.Service/`)
- Исправить нормализацию `AppId` из WFP-событий (NT device path → DOS path, системные процессы), чтобы легитимные процессы не отображались как `Unknown`.

---

### 4. UI & UX (`Proxy → FireWall`, Модальное окно пресета, вёрстка кнопок)

#### [MODIFY] UiPolicySynchronizer & MainViewModel (`ProxyControl/Services/`, `ProxyControl/ViewModels/`)
- Синхронизировать раздельные `FirewallRules` и `ProxyRules` в `PolicyDocument` и при сохранении конфигурации.

#### [MODIFY] FirewallMonitorViewModel & FirewallMonitorView (`ProxyControl/ViewModels/`, `ProxyControl/Views/`)
- **Ручная кнопка `Proxy → FireWall`:** на экране правил FireWall; показывает диалог подтверждения со счётчиками («Добавить X, пропустить Y дубликатов»); копирует только `Proxy`/`Direct` из `ProxyRules` в `FirewallRules` как `Allow` (включая глобальные доменные), игнорируя `Block` и дубликаты `(App, Destination)`. Строго односторонняя и ручная.
- **Модальное окно пресета в Мониторе FireWall:** при клике по действию на событии открывает редактируемое окно с предзаполненным пресетом (процесс/`*`, цель, секция КПП 1 с чекбоксом/`Allow`/`LanOnly`/`Block`/направлением, секция КПП 2 с чекбоксом/`Proxy`+профиль/`Direct`/`Block`). При подтверждении создаются независимые правила в отмеченных списках (`FirewallRules` и/или `ProxyRules`).
- **Вёрстка кнопок (`FirewallMonitorView.xaml`, `RulesNextView.xaml`):** заменить жёсткие `DockPanel` + горизонтальный `StackPanel` на адаптивный `WrapPanel` и корректные отступы/размеры, чтобы элементы не съезжали и не обрезались при стандартном размере окна.

---

## Verification Plan

### Automated Tests
1. **Тесты политики и компиляции (`dotnet test`):**
   - Матрица `(Normal / AllowOutgoing / BlockAll / Disabled) × (ProxyOnly / TunOnly / Mixed) × (BlackList / WhiteList)`.
   - Регрессионные тесты `ERR_TUNNEL_CONNECTION_FAILED` для `Direct` и `WhiteList` в `ProxyOnly` и `TunOnly` при `Normal`.
   - Тесты разделения `FirewallRules` и `ProxyRules`, миграции legacy `Rules` и `monitor-*` (`Action = Proxy` → `Allow` в КПП 1).
   - Тесты примера: `chrome.exe` + `Firewall Allow *` + `Proxy google.com → Proxy` + `WhiteList` (`google.com → Proxy`, `youtube.com → Direct`, `edge.exe → Block`).
2. **Тесты локального прокси и определения процесса:**
   - Точечное правило КПП 1 (`Allow google.com`) в `ProxyOnly` + `Normal`: `google.com` проходит через loopback, `youtube.com` блокируется КПП 1, прямой обход закрыт WFP.
   - Поиск PID по IPv4/IPv6 таблицам, fallback `NtQuerySystemInformation` и сохранение `UnknownPidFailClosed` в `Normal`.
3. **Тесты UI ViewModel:**
   - Ручной односторонний импорт `Proxy → FireWall` (только разрешающие, без `Block`, без дубликатов, без обратного копирования).
   - Модальное окно пресета в Мониторе FireWall (создание независимых правил в `FirewallRules` и `ProxyRules`, и только в `FirewallRules` для `Block`).
4. **Сборка `Release`:** `dotnet build -c Release` без ошибок.

### Manual Verification
1. **Живая проверка на Windows (`ProxyOnly`, `TunOnly`, `Mixed` при `Normal`):**
   - Проверить сценарий с браузером (`chrome.exe` с `Allow *`, `WhiteList`, `google.com → Proxy`) — убедиться, что `Direct` и `WhiteList` работают без `ERR_TUNNEL_CONNECTION_FAILED`, а `edge.exe` без правила FireWall блокируется.
2. **Точечное доменное правило в `ProxyOnly` + `Normal`:**
   - Проверить, что разрешённый домен открывается, а неразрешённый блокируется КПП 1.
3. **Проверка `Unknown`-процессов:**
   - Проверить реальные события в Мониторе FireWall и логах на IPv4/IPv6 — процессы определяются корректно.
4. **Проверка UI:**
   - Проверить кнопку `Proxy → FireWall`, модальное окно пресета и перенос/видимость всех кнопок при разных размерах окна.
