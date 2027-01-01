<#
.SYNOPSIS
    Полная пересборка ProxyControl NEXT и Firewall.Service, корректное закрытие ПО,
    обновление файлов службы, перезапуск службы и запуск свежего ProxyControl.exe.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\Rebuild-And-Restart.ps1

.EXAMPLE
    .\scripts\Rebuild-And-Restart.ps1 -NoLaunch
#>
[CmdletBinding()]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",
    [switch]$SkipFirewallService,
    [switch]$NoLaunch,
    [switch]$Restore
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $PSScriptRoot
$serviceName = "ProxyControl.Firewall.Service"
$appProj = Join-Path $repo "ProxyControl\ProxyControl.csproj"
$fwProj = Join-Path $repo "src\ProxyControl.Firewall.Service\ProxyControl.Firewall.Service.csproj"
$appOutDir = Join-Path $repo "ProxyControl\bin\$Configuration\net10.0-windows"
$appExe = Join-Path $appOutDir "ProxyControl.exe"
$fwBuildDir = Join-Path $repo "src\ProxyControl.Firewall.Service\bin\$Configuration\net48"
$fwBuildExe = Join-Path $fwBuildDir "ProxyControl.Firewall.Service.exe"

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-LastExit([string]$Step) {
    if ($LASTEXITCODE -ne 0) {
        throw "[$Step] завершился с кодом ошибки $LASTEXITCODE."
    }
}

function Get-ServiceExecutablePath([string]$Name) {
    $svc = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if (-not $svc -or [string]::IsNullOrWhiteSpace($svc.PathName)) {
        return $null
    }

    $raw = $svc.PathName.Trim()
    if ($raw.StartsWith('"')) {
        $endQuote = $raw.IndexOf('"', 1)
        if ($endQuote -gt 1) {
            return $raw.Substring(1, $endQuote - 1)
        }
    }

    return ($raw -split '\s+')[0]
}

function Stop-AppGracefully {
    $procs = @(Get-Process -Name "ProxyControl" -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) {
        Write-Host "  ProxyControl.exe не запущен." -ForegroundColor DarkGray
        return
    }

    Write-Host "  Отправляю мягкий запрос на закрытие ProxyControl.exe..." -ForegroundColor Yellow
    foreach ($p in $procs) {
        try {
            if ($p.MainWindowHandle -ne [IntPtr]::Zero) {
                [void]$p.CloseMainWindow()
            }
        }
        catch { }
    }

    $deadline = (Get-Date).AddSeconds(6)
    while ((Get-Date) -lt $deadline) {
        $alive = @(Get-Process -Name "ProxyControl" -ErrorAction SilentlyContinue)
        if ($alive.Count -eq 0) {
            Write-Host "  ProxyControl.exe корректно закрылся." -ForegroundColor Green
            return
        }
        Start-Sleep -Milliseconds 300
    }

    Write-Host "  Процесс ещё работает — завершаю принудительно..." -ForegroundColor Yellow
    Get-Process -Name "ProxyControl" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if (-not (Get-Process -Name "ProxyControl" -ErrorAction SilentlyContinue)) {
            Write-Host "  ProxyControl.exe остановлен." -ForegroundColor Green
            return
        }
        Start-Sleep -Milliseconds 250
    }

    throw "Не удалось завершить процесс ProxyControl.exe."
}

function Stop-ChildCoresInRepo {
    $repoPrefix = [IO.Path]::GetFullPath($repo).TrimEnd('\') + '\'
    foreach ($coreName in @("sing-box", "xray")) {
        $cores = @(Get-Process -Name $coreName -ErrorAction SilentlyContinue)
        foreach ($c in $cores) {
            try {
                $path = $c.Path
                if ($path -and ([IO.Path]::GetFullPath($path)).StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                    Write-Host "  Останавливаю дочернее ядро $coreName (PID $($c.Id))..." -ForegroundColor DarkGray
                    Stop-Process -Id $c.Id -Force -ErrorAction SilentlyContinue
                }
            }
            catch { }
        }
    }
}

function Wait-ForServiceStatus([string]$Name, [System.ServiceProcess.ServiceControllerStatus]$TargetStatus, [int]$TimeoutSeconds = 15) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if (-not $svc) {
            return $false
        }
        if ($svc.Status -eq $TargetStatus) {
            return $true
        }
        Start-Sleep -Milliseconds 300
    }
    return $false
}

function Invoke-DotnetBuild([string]$ProjectPath, [string]$Label) {
    $buildArgs = @("build", $ProjectPath, "-c", $Configuration, "-m:1", "--disable-build-servers")
    if (-not $Restore) {
        $buildArgs += "--no-restore"
    }
    Write-Host "  dotnet $($buildArgs -join ' ')" -ForegroundColor DarkGray
    & dotnet @buildArgs
    Assert-LastExit $Label
}

Push-Location $repo
try {
    # Чтение текущей версии
    $propsPath = Join-Path $repo "Directory.Build.props"
    $versionText = "unknown"
    if (Test-Path -LiteralPath $propsPath) {
        [xml]$props = Get-Content -LiteralPath $propsPath -Raw
        $versionText = "$($props.Project.PropertyGroup.VersionPrefix).$($props.Project.PropertyGroup.BuildNumber)"
    }

    Write-Host "`n=== ProxyControl NEXT: пересборка и перезапуск ($Configuration, v$versionText) ===" -ForegroundColor Cyan

    $svcExe = Get-ServiceExecutablePath -Name $serviceName
    $hasService = -not [string]::IsNullOrWhiteSpace($svcExe)
    $isAdmin = Test-IsAdministrator

    if (-not $SkipFirewallService -and $hasService -and -not $isAdmin) {
        throw "Обнаружена служба '$serviceName'. Запустите PowerShell от имени администратора (или укажите -SkipFirewallService)."
    }

    # 1. Закрытие ПО и дочерних ядер из папки репозитория
    Write-Host "`n[1/5] Закрытие ProxyControl и освобождение файлов..." -ForegroundColor Cyan
    Stop-AppGracefully
    Stop-ChildCoresInRepo

    # 2. Остановка службы Firewall
    Write-Host "`n[2/5] Остановка службы $serviceName..." -ForegroundColor Cyan
    if ($SkipFirewallService) {
        Write-Host "  Пропущено (-SkipFirewallService)." -ForegroundColor DarkGray
    }
    elseif (-not $hasService) {
        Write-Host "  Служба '$serviceName' не установлена — шаг пропущен." -ForegroundColor DarkGray
    }
    else {
        $svcObj = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($svcObj -and $svcObj.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            Stop-Service -Name $serviceName -Force -ErrorAction Stop
            if (-not (Wait-ForServiceStatus -Name $serviceName -TargetStatus Stopped -TimeoutSeconds 20)) {
                throw "Служба '$serviceName' не перешла в состояние Stopped за 20 секунд."
            }
            Write-Host "  Служба остановлена." -ForegroundColor Green
        }
        else {
            Write-Host "  Служба уже остановлена." -ForegroundColor DarkGray
        }
    }

    # 3. Сборка ProxyControl и Firewall.Service
    Write-Host "`n[3/5] Сборка проектов ($Configuration)..." -ForegroundColor Cyan
    Invoke-DotnetBuild -ProjectPath $appProj -Label "Сборка ProxyControl"
    if (-not $SkipFirewallService) {
        Invoke-DotnetBuild -ProjectPath $fwProj -Label "Сборка ProxyControl.Firewall.Service"
    }

    # 4. Обновление файлов и запуск службы Firewall
    Write-Host "`n[4/5] Обновление и запуск службы $serviceName..." -ForegroundColor Cyan
    if ($SkipFirewallService) {
        Write-Host "  Пропущено (-SkipFirewallService)." -ForegroundColor DarkGray
    }
    elseif (-not $hasService) {
        Write-Host "  Служба не установлена — файлы собраны в $fwBuildDir" -ForegroundColor DarkGray
    }
    else {
        if (-not (Test-Path -LiteralPath $fwBuildExe)) {
            throw "Не найден собранный файл службы: $fwBuildExe"
        }

        $svcDir = Split-Path -Parent $svcExe
        $srcNorm = [IO.Path]::GetFullPath($fwBuildDir).TrimEnd('\')
        $dstNorm = [IO.Path]::GetFullPath($svcDir).TrimEnd('\')

        if ($srcNorm.Equals($dstNorm, [StringComparison]::OrdinalIgnoreCase)) {
            Write-Host "  Служба уже указывает напрямую на папку сборки: $dstNorm" -ForegroundColor DarkGray
        }
        else {
            Write-Host "  Копирую $srcNorm\* -> $dstNorm" -ForegroundColor DarkGray
            Copy-Item -Path (Join-Path $srcNorm "*") -Destination $dstNorm -Recurse -Force
            Write-Host "  Файлы службы обновлены." -ForegroundColor Green
        }

        Start-Service -Name $serviceName -ErrorAction Stop
        if (-not (Wait-ForServiceStatus -Name $serviceName -TargetStatus Running -TimeoutSeconds 20)) {
            throw "Служба '$serviceName' не перешла в состояние Running за 20 секунд."
        }
        Write-Host "  Служба запущена." -ForegroundColor Green
    }

    # 5. Проверка артефактов и запуск ProxyControl.exe
    Write-Host "`n[5/5] Проверка и запуск ProxyControl.exe..." -ForegroundColor Cyan
    if (-not (Test-Path -LiteralPath $appExe)) {
        throw "Не найден собранный файл приложения: $appExe"
    }

    $appVer = (Get-Item -LiteralPath $appExe).VersionInfo.FileVersion
    Write-Host "  ProxyControl.exe: $appExe (v$appVer)" -ForegroundColor Green
    if ($hasService -and (Test-Path -LiteralPath $svcExe)) {
        $fwVer = (Get-Item -LiteralPath $svcExe).VersionInfo.FileVersion
        Write-Host "  Firewall.Service: $svcExe (v$fwVer)" -ForegroundColor Green
    }

    if ($NoLaunch) {
        Write-Host "  Запуск пропущен (-NoLaunch)." -ForegroundColor DarkGray
    }
    else {
        Start-Process -FilePath $appExe -WorkingDirectory $appOutDir
        Write-Host "  ProxyControl.exe запущен." -ForegroundColor Green
    }

    Write-Host "`n=== Готово (v$versionText) ===`n" -ForegroundColor Cyan
}
catch {
    Write-Host "`nОШИБКА: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
finally {
    Pop-Location
}
