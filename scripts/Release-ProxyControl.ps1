<#
.SYNOPSIS
    Полный релизный пайплайн ProxyControl NEXT:
    1) Проверка git и версии из Directory.Build.props
    2) Прогон тестов (опционально)
    3) Self-contained сборка (ProxyControl win-x64 + Firewall.Service net48 + cores + scripts + legal)
    4) Подпись всех неподписанных .exe/.dll сертификатом (через Sign-Release.ps1)
    5) Упаковка в portable ZIP + генерация .sha256
    6) Push текущей ветки, merge в master, создание и push тега v<version>
    7) Создание GitHub Release с красивым описанием и загрузкой архива + .sha256

.EXAMPLE
    # Полный релиз (с установленными CODE_SIGN_PFX_PATH и CODE_SIGN_PFX_PASSWORD):
    .\scripts\Release-ProxyControl.ps1

.EXAMPLE
    # Проверка без push/merge/release:
    .\scripts\Release-ProxyControl.ps1 -DryRun

.EXAMPLE
    # Без подписи (для локальной проверки сборки и архива):
    .\scripts\Release-ProxyControl.ps1 -SkipSign -SkipGit -SkipRelease

.EXAMPLE
    # Создать релиз как черновик (Draft) на GitHub:
    .\scripts\Release-ProxyControl.ps1 -Draft
#>
param(
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [string]$TargetBranch = "master",
    [string]$OutputDir = "artifacts",
    [string]$NotesFile = "",
    [string]$PfxPath = "",
    [switch]$SkipTests,
    [switch]$SkipSign,
    [switch]$SkipGit,
    [switch]$SkipRelease,
    [switch]$AllowDirty,
    [switch]$Draft,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

function Write-Step {
    param([string]$Step, [string]$Text)
    Write-Host ""
    Write-Host "[$Step] $Text" -ForegroundColor Cyan
}

function Invoke-Checked {
    param([string]$CommandDescription, [scriptblock]$Action)
    & $Action
    if ($LASTEXITCODE -ne 0) {
        throw "$CommandDescription failed with exit code $LASTEXITCODE"
    }
}

try {
    # ------------------------------------------------------------------
    # 1. Версия из единого источника Directory.Build.props
    # ------------------------------------------------------------------
    Write-Step "1/7" "Чтение версии из Directory.Build.props"
    $PropsPath = Join-Path $RepoRoot "Directory.Build.props"
    if (-not (Test-Path -LiteralPath $PropsPath)) {
        throw "Не найден Directory.Build.props: $PropsPath"
    }

    [xml]$PropsXml = Get-Content -LiteralPath $PropsPath -Raw
    $VersionPrefix = $PropsXml.Project.PropertyGroup.VersionPrefix
    $BuildNumber = $PropsXml.Project.PropertyGroup.BuildNumber
    if ([string]::IsNullOrWhiteSpace($VersionPrefix) -or [string]::IsNullOrWhiteSpace($BuildNumber)) {
        throw "Не удалось прочитать VersionPrefix / BuildNumber из Directory.Build.props"
    }

    $FullVersion = "$VersionPrefix.$BuildNumber"
    $Tag = "v$FullVersion"
    $CurrentBranch = (git rev-parse --abbrev-ref HEAD).Trim()

    if ([string]::IsNullOrWhiteSpace($NotesFile)) {
        $CandidateNotes = Join-Path $RepoRoot "RELEASE_NOTES-$FullVersion.md"
        if (Test-Path -LiteralPath $CandidateNotes) {
            $NotesFile = $CandidateNotes
        }
    }

    Write-Host "  Версия:         $FullVersion (тег: $Tag)" -ForegroundColor Green
    Write-Host "  Текущая ветка:  $CurrentBranch -> $TargetBranch" -ForegroundColor Green
    Write-Host "  Конфигурация:   $Configuration / $Runtime" -ForegroundColor Green
    Write-Host "  Release notes:  $(if ($NotesFile) { $NotesFile } else { '(авто-генерация gh)' })" -ForegroundColor Green

    if (-not $AllowDirty -and -not $DryRun -and -not $SkipGit) {
        $Dirty = git status --porcelain
        if (-not [string]::IsNullOrWhiteSpace($Dirty)) {
            throw "Рабочее дерево git не чистое. Закоммитьте изменения или запустите с -AllowDirty.`n$Dirty"
        }
    }

    # ------------------------------------------------------------------
    # 2. Проверка тестов
    # ------------------------------------------------------------------
    if (-not $SkipTests) {
        Write-Step "2/7" "Запуск UI и регрессионных тестов"
        $TestFilter = "FullyQualifiedName~FirewallMonitorViewModelTests|FullyQualifiedName~SmoothUiThemeTests|FullyQualifiedName~LocalizationParityTests|FullyQualifiedName~Ticket13eRegressionTests|FullyQualifiedName~Ticket16eFirewallUiAndSchemaTests|FullyQualifiedName~Ticket14cModalZOrderTests|FullyQualifiedName~Ticket14fWfpExitDialogTests|FullyQualifiedName~Ticket14eRoutingModeCardLayoutTests|FullyQualifiedName~UiResponsiveness12fTests|FullyQualifiedName~Ticket17aVersioningTests"
        if ($DryRun) {
            Write-Host "  [DRY-RUN] dotnet test --filter `"$TestFilter`"" -ForegroundColor DarkGray
        }
        else {
            Invoke-Checked "dotnet test" {
                dotnet test "tests\ProxyControl.Tests\ProxyControl.Tests.csproj" -c Debug -m:1 --disable-build-servers --filter $TestFilter
            }
        }
    }
    else {
        Write-Step "2/7" "Тесты пропущены (-SkipTests)"
    }

    # ------------------------------------------------------------------
    # 3. Self-contained публикация и сборка всех файлов
    # ------------------------------------------------------------------
    $StageDir = Join-Path $RepoRoot "$OutputDir\release-$FullVersion\stage"
    $ZipName = "ProxyControl-NEXT-$FullVersion-$Runtime-portable.zip"
    $ZipPath = Join-Path $RepoRoot "$OutputDir\$ZipName"
    $ShaPath = "$ZipPath.sha256"

    Write-Step "3/7" "Self-contained публикация в $StageDir"
    if ($DryRun) {
        Write-Host "  [DRY-RUN] dotnet publish ProxyControl.csproj -c $Configuration -r $Runtime --self-contained true -o $StageDir" -ForegroundColor DarkGray
        Write-Host "  [DRY-RUN] dotnet build ProxyControl.Firewall.Service.csproj -c $Configuration" -ForegroundColor DarkGray
        Write-Host "  [DRY-RUN] copy firewall-service, cores, scripts, LICENSE, THIRD_PARTY_NOTICES.md" -ForegroundColor DarkGray
    }
    else {
        if (Test-Path -LiteralPath $StageDir) { Remove-Item -LiteralPath $StageDir -Recurse -Force }
        New-Item -ItemType Directory -Path $StageDir -Force | Out-Null

        Invoke-Checked "dotnet publish ProxyControl" {
            dotnet publish "ProxyControl\ProxyControl.csproj" -c $Configuration -r $Runtime --self-contained true -o $StageDir
        }

        Invoke-Checked "dotnet build ProxyControl.Firewall.Service (net48)" {
            dotnet build "src\ProxyControl.Firewall.Service\ProxyControl.Firewall.Service.csproj" -c $Configuration
        }

        $FwOutDir = Join-Path $RepoRoot "src\ProxyControl.Firewall.Service\bin\$Configuration\net48"
        $FwStageDir = Join-Path $StageDir "firewall-service"
        New-Item -ItemType Directory -Path $FwStageDir -Force | Out-Null
        Copy-Item -Path "$FwOutDir\*" -Destination $FwStageDir -Recurse -Force

        $CoresSrc = Join-Path $RepoRoot "artifacts\cores"
        if (-not (Test-Path -LiteralPath $CoresSrc)) {
            throw "Не найдена папка с ядрами: $CoresSrc"
        }
        $CoresStageDir = Join-Path $StageDir "cores"
        New-Item -ItemType Directory -Path $CoresStageDir -Force | Out-Null
        Copy-Item -Path "$CoresSrc\*" -Destination $CoresStageDir -Recurse -Force

        $ScriptsStageDir = Join-Path $StageDir "scripts"
        New-Item -ItemType Directory -Path $ScriptsStageDir -Force | Out-Null
        Copy-Item -Path (Join-Path $RepoRoot "scripts\Register-Services.ps1") -Destination $ScriptsStageDir -Force
        Copy-Item -Path (Join-Path $RepoRoot "scripts\Cleanup-All.ps1") -Destination $ScriptsStageDir -Force

        foreach ($LegalFile in @("LICENSE", "THIRD_PARTY_NOTICES.md")) {
            $Src = Join-Path $RepoRoot $LegalFile
            if (Test-Path -LiteralPath $Src) {
                Copy-Item -Path $Src -Destination $StageDir -Force
            }
        }

        # Проверка ключевых файлов перед подписью
        foreach ($Required in @(
            "ProxyControl.exe",
            "proxy.ico",
            "firewall-service\ProxyControl.Firewall.Service.exe",
            "scripts\Register-Services.ps1",
            "scripts\Cleanup-All.ps1"
        )) {
            $CheckPath = Join-Path $StageDir $Required
            if (-not (Test-Path -LiteralPath $CheckPath)) {
                throw "Отсутствует обязательный файл в stage: $Required"
            }
        }
        Write-Host "  Все обязательные файлы на месте." -ForegroundColor Green
    }

    # ------------------------------------------------------------------
    # 4. Подпись сертификатом
    # ------------------------------------------------------------------
    if (-not $SkipSign) {
        Write-Step "4/7" "Подпись файлов сертификатом (Sign-Release.ps1)"
        if ($DryRun) {
            Write-Host "  [DRY-RUN] scripts\Sign-Release.ps1 -TargetDir `"$StageDir`" -OnlyUnsigned" -ForegroundColor DarkGray
        }
        else {
            $PrevPfxPath = $env:CODE_SIGN_PFX_PATH
            $PrevPfxPass = $env:CODE_SIGN_PFX_PASSWORD
            try {
                if (-not [string]::IsNullOrWhiteSpace($PfxPath)) {
                    $env:CODE_SIGN_PFX_PATH = $PfxPath
                }

                if ([string]::IsNullOrWhiteSpace($env:CODE_SIGN_PFX_PATH)) {
                    $InputPfx = Read-Host "Введите путь к PFX-сертификату"
                    $env:CODE_SIGN_PFX_PATH = $InputPfx.Trim().Trim('"')
                }

                if ([string]::IsNullOrWhiteSpace($env:CODE_SIGN_PFX_PASSWORD)) {
                    $SecurePass = Read-Host "Введите пароль PFX-сертификата" -AsSecureString
                    $Bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecurePass)
                    try {
                        $env:CODE_SIGN_PFX_PASSWORD = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($Bstr)
                    }
                    finally {
                        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($Bstr)
                    }
                }

                $SignScript = Join-Path $PSScriptRoot "Sign-Release.ps1"
                & $SignScript -TargetDir $StageDir -OnlyUnsigned
                if ($LASTEXITCODE -ne 0) {
                    throw "Sign-Release.ps1 failed with exit code $LASTEXITCODE"
                }
            }
            finally {
                $env:CODE_SIGN_PFX_PATH = $PrevPfxPath
                $env:CODE_SIGN_PFX_PASSWORD = $PrevPfxPass
            }
        }
    }
    else {
        Write-Step "4/7" "Подпись пропущена (-SkipSign)"
    }

    # ------------------------------------------------------------------
    # 5. Архив ZIP + SHA-256
    # ------------------------------------------------------------------
    Write-Step "5/7" "Создание архива $ZipPath"
    if ($DryRun) {
        Write-Host "  [DRY-RUN] Compress-Archive -Path `"$StageDir\*`" -DestinationPath `"$ZipPath`"" -ForegroundColor DarkGray
        Write-Host "  [DRY-RUN] Get-FileHash SHA256 -> $ShaPath" -ForegroundColor DarkGray
    }
    else {
        if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
        if (Test-Path -LiteralPath $ShaPath) { Remove-Item -LiteralPath $ShaPath -Force }

        Compress-Archive -Path "$StageDir\*" -DestinationPath $ZipPath -CompressionLevel Optimal -Force

        $Hash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        "$Hash *$ZipName" | Out-File -FilePath $ShaPath -Encoding ascii -NoNewline

        $SizeMb = [Math]::Round((Get-Item -LiteralPath $ZipPath).Length / 1MB, 2)
        Write-Host "  Архив готов: $ZipPath ($SizeMb МБ)" -ForegroundColor Green
        Write-Host "  SHA-256:     $Hash" -ForegroundColor Green
    }

    # ------------------------------------------------------------------
    # 6. Git: push ветки -> merge в master -> push -> tag
    # ------------------------------------------------------------------
    if (-not $SkipGit) {
        Write-Step "6/7" "Git push, merge в $TargetBranch и тег $Tag"
        if ($DryRun) {
            Write-Host "  [DRY-RUN] git push -u origin $CurrentBranch" -ForegroundColor DarkGray
            if ($CurrentBranch -ne $TargetBranch) {
                Write-Host "  [DRY-RUN] git checkout $TargetBranch && git pull origin $TargetBranch && git merge --no-ff $CurrentBranch" -ForegroundColor DarkGray
                Write-Host "  [DRY-RUN] git push origin $TargetBranch" -ForegroundColor DarkGray
            }
            Write-Host "  [DRY-RUN] git tag -a $Tag -m `"ProxyControl NEXT $FullVersion`" && git push origin $Tag" -ForegroundColor DarkGray
        }
        else {
            Invoke-Checked "git push $CurrentBranch" { git push -u origin $CurrentBranch }

            if ($CurrentBranch -ne $TargetBranch) {
                Invoke-Checked "git checkout $TargetBranch" { git checkout $TargetBranch }
                Invoke-Checked "git pull origin $TargetBranch" { git pull --ff-only origin $TargetBranch }
                Invoke-Checked "git merge $CurrentBranch" { git merge --no-ff $CurrentBranch -m "Merge branch '$CurrentBranch' into $TargetBranch for release $Tag" }
                Invoke-Checked "git push origin $TargetBranch" { git push origin $TargetBranch }
            }

            $ExistingTag = git tag -l $Tag
            if (-not [string]::IsNullOrWhiteSpace($ExistingTag)) {
                throw "Тег $Tag уже существует локально! Увеличьте BuildNumber в Directory.Build.props."
            }

            Invoke-Checked "git tag $Tag" { git tag -a $Tag -m "ProxyControl NEXT $FullVersion" }
            Invoke-Checked "git push origin $Tag" { git push origin $Tag }

            if ($CurrentBranch -ne $TargetBranch) {
                Invoke-Checked "git checkout $CurrentBranch" { git checkout $CurrentBranch }
            }
        }
    }
    else {
        Write-Step "6/7" "Git push/merge/tag пропущены (-SkipGit)"
    }

    # ------------------------------------------------------------------
    # 7. GitHub Release + загрузка архива и .sha256
    # ------------------------------------------------------------------
    if (-not $SkipRelease) {
        Write-Step "7/7" "Создание GitHub Release $Tag и загрузка артефактов"
        $Gh = Get-Command gh -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
        if (-not $Gh) {
            throw "GitHub CLI (gh) не найден. Установите его (winget install GitHub.cli) и выполните 'gh auth login'."
        }

        $GhArgs = @("release", "create", $Tag, $ZipPath, $ShaPath, "--title", "ProxyControl NEXT $FullVersion")
        if (-not [string]::IsNullOrWhiteSpace($NotesFile) -and (Test-Path -LiteralPath $NotesFile)) {
            $GhArgs += @("--notes-file", $NotesFile)
        }
        else {
            $GhArgs += "--generate-notes"
        }
        if ($Draft) {
            $GhArgs += "--draft"
        }

        if ($DryRun) {
            Write-Host "  [DRY-RUN] gh $($GhArgs -join ' ')" -ForegroundColor DarkGray
        }
        else {
            Invoke-Checked "gh release create" { & $Gh @GhArgs }
            Write-Host "  Релиз $Tag опубликован!" -ForegroundColor Green
        }
    }
    else {
        Write-Step "7/7" "Создание GitHub Release пропущено (-SkipRelease)"
    }

    Write-Host ""
    Write-Host "=====================================================" -ForegroundColor Green
    Write-Host " Релиз ProxyControl NEXT $FullVersion завершён!" -ForegroundColor Green
    Write-Host "=====================================================" -ForegroundColor Green
}
finally {
    Pop-Location
}
