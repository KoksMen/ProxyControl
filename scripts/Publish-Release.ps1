param(
    [string]$PfxPath = "D:\Antigravity projects\SertsCreator\src-tauri\target\release\pki-workspace\apps\ProxyControl-NEXT\ProxyControl-NEXT.pfx",
    [string]$TargetBranch = "master",
    [string]$SigntoolPath = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe",
    [switch]$UpdateLocalService,
    [switch]$RelaunchAfter,
    [switch]$SkipTimestamp
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$repo = Split-Path -Parent $PSScriptRoot
Push-Location $repo

function Assert-LastExit([string]$Step) {
    if ($LASTEXITCODE -ne 0) {
        throw "[$Step] завершился с кодом ошибки $LASTEXITCODE. Выполнение прервано."
    }
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-ServiceExecutablePath([string]$Name) {
    $svc = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if (-not $svc -or [string]::IsNullOrWhiteSpace($svc.PathName)) { return $null }
    $raw = $svc.PathName.Trim()
    if ($raw.StartsWith('"')) {
        $endQuote = $raw.IndexOf('"', 1)
        if ($endQuote -gt 1) { return $raw.Substring(1, $endQuote - 1) }
    }
    return ($raw -split '\s+')[0]
}

function Stop-AppGracefully {
    $procs = @(Get-Process -Name "ProxyControl" -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) { return $false }

    Write-Host "  Мягко закрываю ProxyControl.exe..." -ForegroundColor Yellow
    foreach ($p in $procs) {
        try {
            if ($p.MainWindowHandle -ne [IntPtr]::Zero) { [void]$p.CloseMainWindow() }
        } catch { }
    }
    $deadline = (Get-Date).AddSeconds(6)
    while ((Get-Date) -lt $deadline) {
        if (-not (Get-Process -Name "ProxyControl" -ErrorAction SilentlyContinue)) {
            Write-Host "  ProxyControl.exe корректно закрылся." -ForegroundColor Green
            return $true
        }
        Start-Sleep -Milliseconds 300
    }
    Write-Host "  Завершаю ProxyControl.exe принудительно..." -ForegroundColor Yellow
    Get-Process -Name "ProxyControl" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
    return $true
}

function Stop-ChildCoresInRepo([string]$RepoRoot) {
    $repoPrefix = [IO.Path]::GetFullPath($RepoRoot).TrimEnd('\') + '\'
    foreach ($coreName in @("sing-box", "xray")) {
        foreach ($c in @(Get-Process -Name $coreName -ErrorAction SilentlyContinue)) {
            try {
                if ($c.Path -and ([IO.Path]::GetFullPath($c.Path)).StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                    Stop-Process -Id $c.Id -Force -ErrorAction SilentlyContinue
                }
            } catch { }
        }
    }
}

$serviceName = "ProxyControl.Firewall.Service"
$wasAppRunning = $false
$wasServiceRunning = $false
$pfxPlain = $null
$bstr = [IntPtr]::Zero

try {
    # 0. Предварительные проверки (всё или ничего до начала сборки)
    $propsPath = Join-Path $repo "Directory.Build.props"
    if (-not (Test-Path -LiteralPath $propsPath)) { throw "Не найден Directory.Build.props" }

    [xml]$props = Get-Content -LiteralPath $propsPath -Raw
    $ver = "$($props.Project.PropertyGroup.VersionPrefix).$($props.Project.PropertyGroup.BuildNumber)"
    $tag = "v$ver"
    if ([string]::IsNullOrWhiteSpace($ver) -or $ver -eq ".") { throw "Не удалось прочитать версию из Directory.Build.props" }

    if (-not (Test-Path -LiteralPath $PfxPath)) {
        $PfxPath = (Read-Host "PFX не найден по пути по умолчанию. Укажите полный путь к .pfx").Trim().Trim('"')
        if (-not (Test-Path -LiteralPath $PfxPath)) { throw "PFX файл не найден: $PfxPath" }
    }

    if (-not (Test-Path -LiteralPath $SigntoolPath)) {
        $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
        if ($cmd) { $SigntoolPath = $cmd.Source }
        else { throw "signtool.exe не найден: $SigntoolPath" }
    }

    # Проверка git-токена ДО сборки, чтобы не упасть в самом конце
    $credOut = "protocol=https`nhost=github.com`n`n" | git credential fill
    Assert-LastExit "git credential fill"
    $passLine = $credOut | Where-Object { $_ -like "password=*" } | Select-Object -First 1
    if (-not $passLine) { throw "Не удалось получить GitHub токен через git credential fill." }
    $token = $passLine.Substring(9).Trim()
    if ([string]::IsNullOrWhiteSpace($token)) { throw "Получен пустой GitHub токен." }

    # Безопасный ввод пароля (символы не отображаются)
    $securePass = Read-Host "Введите пароль от PFX-сертификата" -AsSecureString
    if ($securePass.Length -eq 0) { throw "Пароль не может быть пустым." }
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePass)
    $pfxPlain = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)

    $pub     = Join-Path $repo "artifacts\publish-$ver"
    $zipName = "ProxyControl-NEXT-$ver-win-x64.zip"
    $zip     = Join-Path $repo "artifacts\$zipName"
    $shaFile = "$zip.sha256"

    Write-Host "`n=== Релиз ProxyControl NEXT ${tag} ===" -ForegroundColor Cyan

    # 0.5. Корректное закрытие ПО и остановка службы Firewall перед сборкой
    Write-Host "[0/5] Закрытие ProxyControl и освобождение файлов..." -ForegroundColor Cyan
    $wasAppRunning = Stop-AppGracefully
    Stop-ChildCoresInRepo -RepoRoot $repo

    $svcExe = Get-ServiceExecutablePath -Name $serviceName
    $isAdmin = Test-IsAdministrator
    if ($svcExe) {
        $svcObj = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($svcObj -and $svcObj.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            if ($isAdmin) {
                $wasServiceRunning = $true
                Write-Host "  Останавливаю службу $serviceName..." -ForegroundColor Yellow
                Stop-Service -Name $serviceName -Force -ErrorAction Stop
                Start-Sleep -Milliseconds 500
            }
            else {
                Write-Warning "Служба $serviceName запущена, но PowerShell открыт без прав администратора — сборка Firewall.Service может заблокироваться."
            }
        }
    }

    # 1. Self-contained сборка и сбор всех файлов
    Write-Host "[1/5] Сборка self-contained..." -ForegroundColor Cyan
    if (Test-Path -LiteralPath $pub) { Remove-Item -LiteralPath $pub -Recurse -Force }
    New-Item -ItemType Directory -Path $pub -Force | Out-Null

    dotnet publish (Join-Path $repo "ProxyControl\ProxyControl.csproj") -c Release -r win-x64 --self-contained true -o $pub
    Assert-LastExit "dotnet publish ProxyControl"

    dotnet build (Join-Path $repo "src\ProxyControl.Firewall.Service\ProxyControl.Firewall.Service.csproj") -c Release
    Assert-LastExit "dotnet build Firewall.Service"

    New-Item -ItemType Directory -Path "$pub\firewall-service", "$pub\cores", "$pub\scripts" -Force | Out-Null
    Copy-Item "$repo\src\ProxyControl.Firewall.Service\bin\Release\net48\*" "$pub\firewall-service" -Recurse -Force
    Copy-Item "$repo\artifacts\cores\*" "$pub\cores" -Recurse -Force
    Copy-Item "$repo\scripts\Register-Services.ps1", "$repo\scripts\Cleanup-All.ps1" "$pub\scripts" -Force
    Copy-Item "$repo\LICENSE", "$repo\THIRD_PARTY_NOTICES.md" $pub -Force
    Copy-Item "$repo\ProxyControl\proxy.ico" (Join-Path $pub "proxy.ico") -Force

    foreach ($req in @("ProxyControl.exe", "proxy.ico", "firewall-service\ProxyControl.Firewall.Service.exe")) {
        if (-not (Test-Path -LiteralPath (Join-Path $pub $req))) {
            throw "Отсутствует обязательный файл: $req"
        }
    }

    # 2. Подпись всех неподписанных .exe/.dll (используется цепочка прямо из .pfx)
    Write-Host "[2/5] Подпись сертификатом из PFX..." -ForegroundColor Cyan

    $timestampUrls = @(
        "http://timestamp.digicert.com",
        "http://timestamp.sectigo.com",
        "http://timestamp.globalsign.com/tsa/r6advanced1"
    )

    $useTimestamp = -not $SkipTimestamp
    if (-not $useTimestamp) {
        Write-Warning "Подпись без метки времени (-SkipTimestamp)."
    }

    $filesToSign = Get-ChildItem -Path $pub -Recurse -File -Include *.exe, *.dll
    foreach ($file in $filesToSign) {
        if ((Get-AuthenticodeSignature -LiteralPath $file.FullName).Status -ne "Valid") {
            Write-Host "  SIGN: $($file.Name)" -ForegroundColor DarkGray
            $signed = $false
            $lastOutput = ""

            if ($useTimestamp) {
                foreach ($tsUrl in $timestampUrls) {
                    $output = & $SigntoolPath sign /f $PfxPath /p $pfxPlain /fd SHA256 /tr $tsUrl /td SHA256 $file.FullName 2>&1
                    if ($LASTEXITCODE -eq 0) {
                        $signed = $true
                        break
                    }
                    $lastOutput = ($output | Out-String).Trim()
                    if ($lastOutput -match "timestamp server") {
                        Write-Warning "  TSA недоступен: $tsUrl"
                    }
                    else {
                        Write-Warning "  Ошибка signtool для $($file.Name) ($tsUrl): $lastOutput"
                    }
                    Start-Sleep -Milliseconds 400
                }

                if (-not $signed -and $lastOutput -match "timestamp server") {
                    Write-Warning "Все TSA-серверы недоступны (возможно, нет сети без прокси). Переключаюсь на подпись без метки времени для всех оставшихся файлов."
                    $useTimestamp = $false
                }
            }

            if (-not $signed -and -not $useTimestamp) {
                $output = & $SigntoolPath sign /f $PfxPath /p $pfxPlain /fd SHA256 $file.FullName 2>&1
                if ($LASTEXITCODE -eq 0) {
                    $signed = $true
                }
                else {
                    $lastOutput = ($output | Out-String).Trim()
                }
            }

            if (-not $signed) {
                throw "signtool ($($file.Name)) завершился с ошибкой.`n$lastOutput"
            }
        }
    }

    # Проверка встроенной цепочки сертификатов (Root CA -> App CA -> Leaf Code)
    $exeToCheck = Join-Path $pub "ProxyControl.exe"
    $sig = Get-AuthenticodeSignature -LiteralPath $exeToCheck
    if ($sig.SignerCertificate -eq $null) {
        throw "Не удалось прочитать подпись с $exeToCheck"
    }
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    [void]$chain.Build($sig.SignerCertificate)
    Write-Host "  Цепочка сертификатов ProxyControl.exe ($($chain.ChainElements.Count) звеньев):" -ForegroundColor Green
    foreach ($el in $chain.ChainElements) {
        Write-Host "    - $($el.Certificate.Subject)" -ForegroundColor DarkGray
    }
    if ($chain.ChainElements.Count -lt 3) {
        Write-Warning "Внимание: длина цепочки меньше 3 (Root CA -> App CA -> Leaf Code). Проверьте наличие app-ca.crt и root-ca.crt в PFX / на ПК."
    }

    # 3. Архив и SHA-256
    Write-Host "[3/5] Создание архива и SHA-256..." -ForegroundColor Cyan
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    if (Test-Path -LiteralPath $shaFile) { Remove-Item -LiteralPath $shaFile -Force }

    Compress-Archive -Path "$pub\*" -DestinationPath $zip -CompressionLevel Optimal -Force
    if (-not (Test-Path -LiteralPath $zip)) { throw "Архив не создан: $zip" }

    $zipSize = (Get-Item -LiteralPath $zip).Length
    $zipSha  = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
    "$($zipSha.ToLowerInvariant())  $zipName" | Set-Content -Path $shaFile -Encoding ascii

    # 4. Git push, merge в master и тег
    Write-Host "[4/5] Git push, merge в $TargetBranch и тег ${tag}..." -ForegroundColor Cyan
    $branch = (git rev-parse --abbrev-ref HEAD).Trim()
    Assert-LastExit "git rev-parse"

    git push -u origin $branch
    Assert-LastExit "git push $branch"

    if ($branch -ne $TargetBranch) {
        git checkout $TargetBranch
        Assert-LastExit "git checkout $TargetBranch"
        git pull --ff-only origin $TargetBranch
        Assert-LastExit "git pull $TargetBranch"
        git merge --no-ff $branch -m "Merge branch '$branch' into $TargetBranch for release $tag"
        Assert-LastExit "git merge $branch"
        git push origin $TargetBranch
        Assert-LastExit "git push $TargetBranch"
    }

    git tag -fa $tag -m "Release $tag"
    Assert-LastExit "git tag $tag"
    git push origin $tag --force
    Assert-LastExit "git push tag $tag"

    if ($branch -ne $TargetBranch) {
        git checkout $branch
        Assert-LastExit "git checkout $branch"
    }

    # 5. Публикация релиза на GitHub
    Write-Host "[5/5] Публикация релиза на GitHub..." -ForegroundColor Cyan
    $notesPath = Join-Path $repo "RELEASE_NOTES-$ver.md"
    $bt3 = ([string][char]96) * 3
    if (Test-Path -LiteralPath $notesPath) {
        $notesBody = Get-Content -LiteralPath $notesPath -Raw -Encoding UTF8
        $body = "$notesBody`n`n## 📦 Хэш-суммы (Checksums)`n${bt3}text`nFile: $zipName`nSize: $zipSize bytes`nSHA256: $zipSha`n${bt3}"
    }
    else {
        $body = "# Release ${tag}`n`n${bt3}text`nFile: $zipName`nSize: $zipSize bytes`nSHA256: $zipSha`n${bt3}"
    }

    $headers = @{
        Authorization = "Bearer $token"
        Accept        = "application/vnd.github+json"
        "User-Agent"  = "ProxyControl-Release-Script"
    }
    $payload = @{
        tag_name   = $tag
        name       = "ProxyControl NEXT $tag"
        body       = $body
        draft      = $false
        prerelease = $false
    } | ConvertTo-Json -Depth 4

    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/KoksMen/ProxyControl/releases" -Method Post -Headers $headers -ContentType "application/json; charset=utf-8" -Body ([System.Text.Encoding]::UTF8.GetBytes($payload))
    $uploadBase = $rel.upload_url -replace '\{\?name,label\}$', ''

    Invoke-RestMethod -Uri "${uploadBase}?name=$zipName" -Method Post -Headers $headers -ContentType "application/zip" -InFile $zip | Out-Null
    Invoke-RestMethod -Uri "${uploadBase}?name=$zipName.sha256" -Method Post -Headers $headers -ContentType "text/plain" -InFile $shaFile | Out-Null

    foreach ($cert in @("C:\Users\rinsh\Downloads\root-ca.crt", "C:\Users\rinsh\Downloads\app-ca.crt")) {
        if (Test-Path -LiteralPath $cert) {
            $name = [System.IO.Path]::GetFileName($cert)
            Invoke-RestMethod -Uri "${uploadBase}?name=$name" -Method Post -Headers $headers -ContentType "application/x-x509-ca-cert" -InFile $cert | Out-Null
        }
    }

    Write-Host "`nГОТОВО! Релиз опубликован: $($rel.html_url)" -ForegroundColor Green
    Write-Host "SHA-256: $zipSha" -ForegroundColor Green

    # При необходимости обновляем локальную службу и перезапускаем ПО
    if ($UpdateLocalService -and $svcExe -and $isAdmin) {
        $svcDir = Split-Path -Parent $svcExe
        Write-Host "Обновляю локальную службу в $svcDir..." -ForegroundColor Cyan
        Copy-Item "$pub\firewall-service\*" $svcDir -Recurse -Force
        Start-Service -Name $serviceName -ErrorAction Stop
        $wasServiceRunning = $false
        Write-Host "Служба $serviceName обновлена и запущена." -ForegroundColor Green
    }
    elseif ($wasServiceRunning -and $isAdmin) {
        Start-Service -Name $serviceName -ErrorAction SilentlyContinue
        $wasServiceRunning = $false
    }

    if ($RelaunchAfter -or $wasAppRunning) {
        $localExe = Join-Path $pub "ProxyControl.exe"
        if (Test-Path -LiteralPath $localExe) {
            Start-Process -FilePath $localExe -WorkingDirectory $pub
            Write-Host "Запущен $localExe" -ForegroundColor Green
        }
    }
}
catch {
    Write-Host "`nОШИБКА: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
finally {
    if ($wasServiceRunning -and (Test-IsAdministrator)) {
        Start-Service -Name $serviceName -ErrorAction SilentlyContinue
    }
    if ($bstr -ne [IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    $pfxPlain = $null
    $token = $null
    Remove-Item Env:CODE_SIGN_PFX_PASSWORD, Env:CODE_SIGN_PFX_PATH -ErrorAction SilentlyContinue
    Pop-Location
}
