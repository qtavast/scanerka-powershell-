# =====================================================================
# VV scaner PC  - FiveM / GTA V   (wersja 2)
# VVSCANNER-SELF-4104-7F3A9D21-6C84-4B12-A5E8-91D0C2F6B743
# Analiza artefaktów systemowych + głęboka analiza podejrzanych plików
# Skaner NIE zatrzymuje procesów, NIE usuwa plików, NIE zmienia konfiguracji.
# (jedyny zapis: raport HTML na Pulpicie)
# Uruchom jako Administrator, najlepiej przy włączonej grze/FiveM.
# =====================================================================

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference = "SilentlyContinue"

# ---------------- USTAWIENIA ----------------
$ScanTime     = Get-Date
$Since        = $ScanTime.AddDays(-30)
$script:UnreadablePaths = 0
$script:ScannerScriptMarker = 'VVSCANNER-SELF-4104-7F3A9D21-6C84-4B12-A5E8-91D0C2F6B743'
$MaxDeepFiles = 250      # maks. liczba plików do głębokiej analizy (reszta trafia do raportu jako "poza limitem")
$MaxScanMB    = 32       # ile MB pliku przeszukiwać pod kątem ciągów znaków (cały plik do tego limitu)
$DeepUsn      = $true    # czytanie USN Journal (może potrwać do ok. minuty na dysk)
$TotalSteps   = 19
$ReportDir    = [Environment]::GetFolderPath("Desktop")

# Własna baza znanych hashy (SHA256 -> nazwa), np. $KnownBadHashes['ABC123...'] = 'nazwa cheata'
$KnownBadHashes = @{}

$Findings    = New-Object System.Collections.Generic.List[object]
$FileQueue   = @{}
$FileReports = New-Object System.Collections.Generic.List[object]
$script:Step = 0
$script:ProcSigCache = @{}
$script:RxCache = @{}
$script:Wsh = $null

# ---------------- WZORCE ----------------
$SuspiciousPattern = 'cheat|inject|bypass|spoof|hwid|keyauth|kdmapper|aimbot|triggerbot|wallhack|eulen|redengine|skript\.?gg|lumia|executor|loader|menyoo|kiddion|cherax|2take1|mod[ _-]?menu|\besp\b|aim ?assist|no[ _-]?recoil|silent[ _-]?aim|ragebot|unban'
$OddPathPattern    = '\\(Temp|Downloads|AppData|Users\\Public|Desktop|Documents|ProgramData|Windows\\Temp|PerfLogs|\$Recycle\.Bin)\\|^[A-Za-z]:\\[^\\]+\\?$'
$DnsPattern        = 'keyauth\.(win|cc|com)|auth\.gg|cheat|spoof|unknowncheats|eulen|redengine|skript\.gg|lumia|cherax|2take1|mpgh'
$CheatToolPattern  = 'Cheat Engine|CheatEngine|Extreme Injector|Xenos|Process Hacker|System Informer|ReClass|Kiddion|Menyoo|ScriptHook|Eulen|RedEngine|HX Injector|kdmapper|noclip|godmode|dumper|stopper'
$DebugToolPattern  = 'x64dbg|x32dbg|dnSpy|Ghidra|Process Monitor|API Monitor|HxD|Wireshark|Fiddler|Scylla'

# ciągi szukane wewnątrz plików
$CheatStrings = 'keyauth|aimbot|triggerbot|wallhack|spoofer|hwid ?spoof|eulen|redengine|skript\.gg|lumia|menyoo|cheat ?engine|extreme ?injector|kdmapper|manual ?map|silent ?aim|no ?recoil|rapid ?fire|cherax|2take1|ragebot'
$GameStrings  = 'GTA5\.exe|FiveM_|FiveM\.exe|citizenfx|CitizenGame'
$InjectApis   = 'CreateRemoteThread|WriteProcessMemory|VirtualAllocEx|NtCreateThreadEx|NtWriteVirtualMemory|NtMapViewOfSection|QueueUserAPC|SetWindowsHookEx|MiniDumpWriteDump|NtUnmapViewOfSection|ReadProcessMemory'
$AllStrings   = '(?<c>' + $CheatStrings + ')|(?<g>' + $GameStrings + ')|(?<a>' + $InjectApis + ')'
$BrowserPattern = $DnsPattern + '|' + $CheatStrings

$PeExt      = @('.exe','.dll','.sys','.scr','.ocx','.asi','.drv','.cpl','.node','.com','.pif','.xll')
$ScriptExt  = @('.bat','.cmd','.ps1','.vbs','.js','.lua','.py','.hta','.wsf','.lnk','.jar','.msi','.ahk','.au3','.reg','.sct')
$ArchiveExt = @('.zip','.rar','.7z','.iso','.img','.vhd','.vhdx','.vmdk','.cab','.gz','.tar')
$InterestExt = $PeExt + $ScriptExt + $ArchiveExt + @('.dat','.tmp','.bin')

$VulnDrivers = @{
    'dbk64'    = @('Wysoki','Sterownik Cheat Engine (DBK)')
    'dbk32'    = @('Wysoki','Sterownik Cheat Engine (DBK)')
    'iqvw64e'  = @('Wysoki','Sterownik Intel używany m.in. przez kdmapper')
    'capcom'   = @('Wysoki','Capcom.sys - znany podatny sterownik')
    'kprocesshacker' = @('Wysoki','Sterownik Process Hacker')
    'mhyprot2' = @('Wysoki','Sterownik anti-cheat Genshin - nadużywany do ataków')
    'gdrv'     = @('Średni','Sterownik Gigabyte - podatny')
    'asio'     = @('Średni','Sterownik ASUS - podatny')
    'asmmap64' = @('Średni','Sterownik ASRock - podatny')
    'atillk64' = @('Średni','Sterownik ATI - podatny')
    'physmem'  = @('Średni','Sterownik dostępu do pamięci fizycznej')
    'rtcore64' = @('Średni','Sterownik MSI Afterburner (może być legalny)')
    'winring0x64' = @('Średni','Sterownik WinRing0 (używany też przez legalne programy)')
    'inpoutx64'= @('Średni','Sterownik dostępu do portów I/O')
    'eneio64'  = @('Średni','Sterownik ENE - podatny')
    'dbutil_2_3' = @('Średni','Sterownik Dell - podatny')
    'gmer64'   = @('Średni','Sterownik GMER (anty-rootkit) - bywa nadużywany')
    'ntiolib_x64' = @('Średni','Sterownik MSI NTIOLib - podatny')
    'glckio2'  = @('Średni','Sterownik GLCKIO2 (ASRock/Gigabyte) - podatny')
    'amifldrv64' = @('Średni','Sterownik AMI flash - podatny')
    'cpuz141'  = @('Średni','Sterownik CPU-Z (dostęp do pamięci/MSR)')
    'speedfan' = @('Średni','Sterownik SpeedFan - podatny')
    'winio64'  = @('Średni','Sterownik WinIO - dostęp do pamięci fizycznej/portów')
    'winio32'  = @('Średni','Sterownik WinIO - dostęp do pamięci fizycznej/portów')
    'procexp152' = @('Niski','Sterownik Process Explorer')
}

# ---------------- METODY WYKRYCIA (skąd plik został wyciągnięty) ----------------
# Każdy powód wytypowania pliku (Register-File) jest przypisywany do metody. Kolejność ma znaczenie.
$MethodMap = @(
    [pscustomobject]@{ Pattern = '^Event \d+';                  Method = 'Event Viewer';      Where = 'Podgląd zdarzeń (eventvwr.msc): Security 4688, System 7045, Defender, CodeIntegrity' }
    [pscustomobject]@{ Pattern = 'historii PowerShell';         Method = 'PowerShell';        Where = '%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt' }
    [pscustomobject]@{ Pattern = '^UserAssist';                 Method = 'UserAssist';        Where = 'Rejestr: HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist (nazwy w ROT13)' }
    [pscustomobject]@{ Pattern = '^MUICache';                   Method = 'MUICache';          Where = 'Rejestr: HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache' }
    [pscustomobject]@{ Pattern = '^Compatibility Assistant';    Method = 'Compat Assistant';  Where = 'Rejestr: HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store' }
    [pscustomobject]@{ Pattern = '^BAM';                        Method = 'BAM';               Where = 'Rejestr: HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>' }
    [pscustomobject]@{ Pattern = 'linią poleceń|CommandLine|^działający proces'; Method = 'Procesy'; Where = 'Działające procesy (Win32_Process: ścieżka, podpis, linia poleceń, tytuł okna)' }
    [pscustomobject]@{ Pattern = '^moduł załadowany';           Method = 'Moduły gry';        Where = 'Biblioteki DLL załadowane do procesów GTA5 / FiveM (Process.Modules)' }
    [pscustomobject]@{ Pattern = '^usługa ';                    Method = 'Usługi';            Where = 'Usługi Windows (services.msc / Win32_Service)' }
    [pscustomobject]@{ Pattern = '^zadanie harmonogramu';       Method = 'Harmonogram zadań'; Where = 'Harmonogram zadań (taskschd.msc)' }
    [pscustomobject]@{ Pattern = 'autostart';                   Method = 'Autostart';         Where = 'Rejestr Run/RunOnce, IFEO, Winlogon, folder Autostart, subskrypcje WMI' }
    [pscustomobject]@{ Pattern = '^aktywne połączenie';         Method = 'Sieć';              Where = 'Aktywne połączenia TCP (Get-NetTCPConnection / resmon)' }
    [pscustomobject]@{ Pattern = 'Defender';                    Method = 'Defender';          Where = 'Microsoft Defender: wykrycia, wykluczenia (Get-MpThreatDetection / Get-MpPreference)' }
    [pscustomobject]@{ Pattern = '^zainstalowany program|^folder programu'; Method = 'Oprogramowanie'; Where = 'Rejestr Uninstall oraz foldery Program Files / AppData\Local\Programs' }
    [pscustomobject]@{ Pattern = '^sterownik';                  Method = 'Sterowniki';        Where = 'Sterowniki jądra (Win32_SystemDriver) - lista znanych podatnych + weryfikacja podpisu' }
    [pscustomobject]@{ Pattern = 'GTA V';                       Method = 'GTA V';             Where = 'Katalog instalacyjny GTA V (ASI, proxy DLL, scripts, plugins)' }
    [pscustomobject]@{ Pattern = 'FiveM';                       Method = 'FiveM';             Where = '%LOCALAPPDATA%\FiveM\FiveM.app (plugins, proxy DLL, niepodpisane pliki)' }
    [pscustomobject]@{ Pattern = 'Kosz';                        Method = 'Kosz';              Where = '$Recycle.Bin: pliki $I (ścieżka i czas usunięcia) oraz zawartość $R' }
    [pscustomobject]@{ Pattern = 'przeglądark';                 Method = 'Przeglądarka';      Where = 'Historia Chrome/Edge/Brave/Opera/Firefox (pliki History / places.sqlite)' }
    [pscustomobject]@{ Pattern = '^cel skrótu';                 Method = 'Skrót (LNK)';       Where = 'Skrót .lnk wskazujący na ten plik (cel + argumenty)' }
    [pscustomobject]@{ Pattern = 'LNK|ostatnio otwierany';      Method = 'Ostatnie pliki';    Where = '%APPDATA%\Microsoft\Windows\Recent (skróty do ostatnio otwieranych plików)' }
    [pscustomobject]@{ Pattern = '^MOTW';                       Method = 'Mark-of-the-Web';   Where = 'Strumień NTFS Zone.Identifier pliku (HostUrl / ReferrerUrl)' }
    [pscustomobject]@{ Pattern = 'wzorca|nietypowej lokalizacji|niepodpisany|podejrzanej nazwie|nagłówkiem PE'; Method = 'Przeszukanie dysku'; Where = 'Rekurencyjne przeszukanie folderów (Pobrane, Pulpit, Temp, AppData, inne dyski...)' }
)
$DefaultMethod = [pscustomobject]@{ Pattern = '.'; Method = 'Inne'; Where = 'Inne źródło' }

# ---------------- FUNKCJE POMOCNICZE ----------------
function Write-Step([string]$Text) {
    $script:Step++
    Write-Host ("[{0}/{1}] {2}" -f $script:Step, $TotalSteps, $Text) -ForegroundColor Yellow
}

function Add-Finding {
    param([string]$Category, [string]$Severity, [string]$Title, [string]$Details, [string]$Evidence)
    $Findings.Add([pscustomobject]@{
        Category = $Category; Severity = $Severity; Title = $Title; Details = $Details; Evidence = $Evidence
    })
}

function Resolve-Method([string]$Reason) {
    foreach ($m in $MethodMap) { if ($Reason -match $m.Pattern) { return $m } }
    return $DefaultMethod
}

function Get-FileTypeGroup([string]$Ext) {
    switch ($Ext) {
        { $_ -in @('.exe','.scr','.com','.pif','.xll') } { return 'Programy (EXE)' }
        { $_ -in @('.dll','.asi','.ocx','.cpl','.node') } { return 'Biblioteki (DLL/ASI)' }
        { $_ -in @('.sys','.drv') } { return 'Sterowniki (SYS)' }
        { $_ -in @('.ps1','.bat','.cmd','.vbs','.js','.lua','.py','.hta','.wsf','.ahk','.au3','.reg','.sct','.jar','.msi') } { return 'Skrypty i instalatory' }
        '.lnk' { return 'Skróty (LNK)' }
        { $_ -in @('.zip','.rar','.7z','.iso','.img','.vhd','.vhdx','.vmdk','.cab','.gz','.tar') } { return 'Archiwa i obrazy dysków' }
        default { return 'Inne' }
    }
}

function New-FileReport {
    param([string]$Path, [int]$Score, [string]$Severity, [string[]]$Flags, [string[]]$Lines, [string[]]$Reasons)
    $ext = ''
    try { $ext = [IO.Path]::GetExtension($Path).ToLower() } catch {}
    return [pscustomobject]@{
        Path = $Path; Score = $Score; Severity = $Severity
        Flags = @($Flags); Lines = @($Lines); Reasons = @($Reasons)
        Ext = $ext; Type = (Get-FileTypeGroup $ext)
    }
}

function Get-ExePathFromCommand([string]$Command) {
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    if ($c -match '^"?([A-Za-z]:\\[^"]*?\.(exe|dll|sys|bat|cmd|ps1|vbs|scr|com))') { return $Matches[1] }
    return $null
}

function Resolve-DriverPath([string]$p) {
    if ([string]::IsNullOrWhiteSpace($p)) { return $null }
    $x = $p.Trim().Trim('"')
    $x = $x -replace '^\\\?\?\\', ''
    $x = $x -replace '^\\SystemRoot', $env:SystemRoot
    $x = $x -replace '^system32\\', ($env:SystemRoot + '\system32\')
    return [Environment]::ExpandEnvironmentVariables($x)
}

function Register-File {
    param([string]$Path, [string]$Reason)
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $Path = $Path.Trim().Trim('"')
    if ($Path -notmatch '^[A-Za-z]:\\') { return }
    $key = $Path.ToLower()
    if (-not $FileQueue.ContainsKey($key)) {
        $FileQueue[$key] = [pscustomobject]@{ Path = $Path; Reasons = (New-Object System.Collections.Generic.List[string]) }
    }
    if (-not $FileQueue[$key].Reasons.Contains($Reason)) { $FileQueue[$key].Reasons.Add($Reason) }

    # skrót .lnk: rejestrujemy także cel skrótu i pliki z argumentów
    if ($Path -match '\.lnk$' -and $Reason -notmatch '^cel skrótu') {
        try {
            if (-not $script:Wsh) { $script:Wsh = New-Object -ComObject WScript.Shell }
            $lnk = $script:Wsh.CreateShortcut($Path)
            if ($lnk.TargetPath -and $lnk.TargetPath -notmatch '\.lnk$') { Register-File $lnk.TargetPath "cel skrótu ($Path)" }
            $ar = [regex]::Match([string]$lnk.Arguments, '(?i)([A-Z]:\\[^"]+?\.(?:ps1|bat|cmd|vbs|js|hta|wsf|dll|exe|lua))')
            if ($ar.Success) { Register-File $ar.Groups[1].Value "cel skrótu - argument ($Path)" }
        } catch {}
    }
}

function Get-QueuePriority {
    param($Entry)
    $score = 0
    foreach ($reason in $Entry.Reasons) {
        if ($reason -match 'Defender|sterownik|moduł załadowany|wykrycie|znany hash') { $score += 100 }
        elseif ($reason -match 'Event \d+|działający proces|wstrzyk|plugins|przeglądark|Kosz') { $score += 70 }
        elseif ($reason -match 'BAM|UserAssist|Prefetch|Compatibility|uruchomienie|MUICache|autostart|usługa|zadanie|cel skrótu|MOTW|nagłówkiem PE') { $score += 45 }
        elseif ($reason -match 'niepodpisany|nietypowa lokalizacja|wzorca') { $score += 20 }
        else { $score += 5 }
    }
    return $score
}

function ConvertFrom-Rot13([string]$s) {
    -join ($s.ToCharArray() | ForEach-Object {
        $c = [int]$_
        if ($c -ge 65 -and $c -le 90) { [char]((($c - 65 + 13) % 26) + 65) }
        elseif ($c -ge 97 -and $c -le 122) { [char]((($c - 97 + 13) % 26) + 97) }
        else { $_ }
    })
}

function Read-FileBytes([string]$Path, [int]$Max) {
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        $len = [int][Math]::Min($fs.Length, $Max)
        $buf = New-Object byte[] $len
        $read = 0
        while ($read -lt $len) {
            $n = $fs.Read($buf, $read, $len - $read)
            if ($n -le 0) { break }
            $read += $n
        }
        return $buf
    } catch { return $null } finally { if ($fs) { $fs.Close() } }
}

function Test-MzHeader([string]$Path) {
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        if ($fs.Length -lt 64) { return $false }
        $b = New-Object byte[] 2
        if ($fs.Read($b, 0, 2) -lt 2) { return $false }
        return ($b[0] -eq 0x4D -and $b[1] -eq 0x5A)
    } catch { return $false } finally { if ($fs) { $fs.Close() } }
}

# Przeszukuje CAŁY plik (do $MaxMB) kawałkami po 4 MB, z zakładką między kawałkami.
# Dla -Utf16 dekoduje ciągi UTF-16 z dwóch przesunięć (parzystego i nieparzystego).
function Get-RegexMatchesInFile {
    param([string]$Path, [string]$Pattern, [int]$MaxMB = 32, [bool]$Utf16 = $false, [int]$MaxHits = 500)
    $results = New-Object System.Collections.Generic.List[object]
    if (-not $script:RxCache.ContainsKey($Pattern)) {
        $opt = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Compiled
        $script:RxCache[$Pattern] = New-Object System.Text.RegularExpressions.Regex($Pattern, $opt)
    }
    $rx = $script:RxCache[$Pattern]
    $latin = [System.Text.Encoding]::GetEncoding(28591)
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        $limit = [int64]$MaxMB * 1048576
        $chunk = 4194304
        $overlap = 1024
        $buf = New-Object byte[] ($chunk + $overlap)
        $pos = [int64]0
        while ($pos -lt $fs.Length -and $pos -lt $limit -and $results.Count -lt $MaxHits) {
            [void]$fs.Seek($pos, 'Begin')
            $n = 0
            while ($n -lt $buf.Length) {
                $r = $fs.Read($buf, $n, $buf.Length - $n)
                if ($r -le 0) { break }
                $n += $r
            }
            if ($n -le 0) { break }
            $isLast = (($pos + $chunk) -ge $fs.Length) -or (($pos + $chunk) -ge $limit)
            $passes = @(@{ Enc = $latin; Off = 0; Div = 1 })
            if ($Utf16) {
                $passes += @{ Enc = [System.Text.Encoding]::Unicode; Off = 0; Div = 2 }
                $passes += @{ Enc = [System.Text.Encoding]::Unicode; Off = 1; Div = 2 }
            }
            foreach ($ps in $passes) {
                $cnt = $n - $ps.Off
                if ($ps.Div -eq 2) { $cnt = $cnt - ($cnt % 2) }
                if ($cnt -le 0) { continue }
                $text = $ps.Enc.GetString($buf, $ps.Off, $cnt)
                foreach ($m in $rx.Matches($text)) {
                    if ((-not $isLast) -and (($m.Index * $ps.Div) -ge $chunk)) { continue }
                    $kind = 'x'
                    if ($m.Groups['c'].Success) { $kind = 'c' } elseif ($m.Groups['g'].Success) { $kind = 'g' } elseif ($m.Groups['a'].Success) { $kind = 'a' }
                    $results.Add([pscustomobject]@{ Value = $m.Value; Kind = $kind })
                    if ($results.Count -ge $MaxHits) { break }
                }
                if ($results.Count -ge $MaxHits) { break }
            }
            $pos += $chunk
        }
    } catch {} finally { if ($fs) { $fs.Close() } }
    return $results.ToArray()
}

function Get-FileEntropy([string]$Path) {
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        $size = 524288
        if ($fs.Length -le 0) { return 0 }
        $start = [Math]::Max(0, [int64]($fs.Length / 2) - ($size / 2))
        [void]$fs.Seek($start, 'Begin')
        $buf = New-Object byte[] $size
        $n = $fs.Read($buf, 0, $size)
        if ($n -le 0) { return 0 }
        $cnt = New-Object 'long[]' 256
        for ($i = 0; $i -lt $n; $i++) { $cnt[$buf[$i]]++ }
        $e = 0.0
        foreach ($x in $cnt) { if ($x -gt 0) { $p = $x / $n; $e -= $p * [Math]::Log($p, 2) } }
        return [Math]::Round($e, 2)
    } catch { return 0 } finally { if ($fs) { $fs.Close() } }
}

# mapowanie \Device\HarddiskVolumeX -> litera dysku (dla BAM)
$DeviceMap = @{}
try {
    if (-not ('Native.Dos' -as [type])) {
        Add-Type -Namespace Native -Name Dos -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)] public static extern uint QueryDosDevice(string lpDeviceName, System.Text.StringBuilder lpTargetPath, int ucchMax);' -ErrorAction Stop
    }
    foreach ($l in [char[]]'CDEFGHIJKLMNOPQRSTUVWXYZ') {
        $sb = New-Object System.Text.StringBuilder 260
        if ([Native.Dos]::QueryDosDevice("$($l):", $sb, 260) -gt 0) { $DeviceMap[$sb.ToString()] = "$($l):" }
    }
} catch {}

function Convert-DevicePath([string]$p) {
    foreach ($k in $DeviceMap.Keys) {
        if ($p.StartsWith($k + '\', [StringComparison]::OrdinalIgnoreCase)) { return $DeviceMap[$k] + $p.Substring($k.Length) }
    }
    return $p
}

# ---------------- KATALOGI GRY ----------------
$FiveMApp = Join-Path $env:LOCALAPPDATA 'FiveM\FiveM.app'
$GtaDirs  = New-Object System.Collections.Generic.List[string]
foreach ($rk in @('HKLM:\SOFTWARE\WOW6432Node\Rockstar Games\Grand Theft Auto V', 'HKLM:\SOFTWARE\Rockstar Games\Grand Theft Auto V')) {
    $v = (Get-ItemProperty -LiteralPath $rk -ErrorAction SilentlyContinue).InstallFolder
    if ($v -and (Test-Path -LiteralPath $v) -and -not $GtaDirs.Contains($v)) { $GtaDirs.Add($v) }
}
$ini = Join-Path $FiveMApp 'CitizenFX.ini'
if (Test-Path -LiteralPath $ini) {
    $iv = (Get-Content -LiteralPath $ini -ErrorAction SilentlyContinue | Select-String -Pattern '^IVPath=(.+)$' | Select-Object -First 1)
    if ($iv) { $p = $iv.Matches[0].Groups[1].Value.Trim(); if ((Test-Path -LiteralPath $p) -and -not $GtaDirs.Contains($p)) { $GtaDirs.Add($p) } }
}
foreach ($p in @("${env:ProgramFiles(x86)}\Steam\steamapps\common\Grand Theft Auto V", "$env:ProgramFiles\Epic Games\GTAV", "$env:ProgramFiles\Rockstar Games\Grand Theft Auto V")) {
    if ((Test-Path -LiteralPath $p) -and -not $GtaDirs.Contains($p)) { $GtaDirs.Add($p) }
}

# ---------------- PROFILE UŻYTKOWNIKÓW I HIVE'Y REJESTRU ----------------
# Jeśli skaner uruchomiono z innego konta administratora niż konto gracza, same HKCU / %APPDATA% / Pulpit
# należałyby do administratora, a nie do gracza. Dlatego skanujemy WSZYSTKIE profile i załadowane hive'y HKU.
$UserProfiles = New-Object System.Collections.Generic.List[string]
foreach ($d in (Get-ChildItem -LiteralPath "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue)) {
    if ($d.Name -in @('Public','Default','Default User','All Users') -or $d.Name -like 'defaultuser*') { continue }
    if (-not $UserProfiles.Contains($d.FullName)) { $UserProfiles.Add($d.FullName) }
}
if ($env:USERPROFILE -and -not $UserProfiles.Contains($env:USERPROFILE)) { $UserProfiles.Add($env:USERPROFILE) }

$UserRegRoots = New-Object System.Collections.Generic.List[object]
foreach ($k in (Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
    if ($k.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$') {
        $UserRegRoots.Add([pscustomobject]@{ Sid = $k.PSChildName; Root = "Registry::HKEY_USERS\$($k.PSChildName)"; Classes = "Registry::HKEY_USERS\$($k.PSChildName)_Classes" })
    }
}
if ($UserRegRoots.Count -eq 0) { $UserRegRoots.Add([pscustomobject]@{ Sid = 'bieżący'; Root = 'HKCU:'; Classes = 'HKCU:\Software\Classes' }) }

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host ""
Write-Host "VV scaner PC " -ForegroundColor Cyan
if (-not $IsAdmin) {
    Write-Host "UWAGA: brak uprawnień administratora - Security log, Prefetch, BAM, USN, Kosz i część modułów mogą nie działać." -ForegroundColor Red
}
if (-not [Environment]::Is64BitProcess) {
    Write-Host "UWAGA: 32-bitowy PowerShell nie odczyta modułów 64-bitowej gry. Uruchom 64-bitowy PowerShell." -ForegroundColor Red
}
Write-Host ("Katalog FiveM: {0}" -f $(if (Test-Path -LiteralPath $FiveMApp) { $FiveMApp } else { 'nie znaleziono' }))
Write-Host ("Katalogi GTA V: {0}" -f $(if ($GtaDirs.Count) { $GtaDirs -join '; ' } else { 'nie znaleziono' }))
Write-Host ("Profile użytkowników: {0}; załadowane hive'y rejestru: {1}" -f $UserProfiles.Count, $UserRegRoots.Count)
Write-Host ""

# =====================================================================
# 1. EVENT VIEWER
# =====================================================================
Write-Step "Analiza Event Viewer..."

$EventLogs = @(
    @{ Log = "Security"; IDs = @(1102,4688,4697,5038) },
    @{ Log = "Microsoft-Windows-PowerShell/Operational"; IDs = @(400,403,4104,600) },
    @{ Log = "Application"; IDs = @(1000) },
    @{ Log = "System"; IDs = @(104,1100,420,7045) },
    @{ Log = "Microsoft-Windows-TaskScheduler/Operational"; IDs = @(106,140,141) },
    @{ Log = "Microsoft-Windows-CodeIntegrity/Operational"; IDs = @(3033,3076,3077) },
    @{ Log = "Microsoft-Windows-Windows Defender/Operational"; IDs = @(1116,1117,5001,5007) }
)
$script:Count4688 = 0
$seen4688 = @{}
$vulnNamesRx = '\b(' + (($VulnDrivers.Keys | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')\.sys'

foreach ($logEntry in $EventLogs) {
    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = $logEntry.Log; ID = $logEntry.IDs; StartTime = $Since } -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -notlike "*NoMatchingEventsFound*") {
            Add-Finding "Event Viewer" "Info" "Brak dostępu do dziennika $($logEntry.Log)" "Dziennik może być niedostępny (uprawnienia / wyłączony)." "$($_.Exception.Message)"
        }
    }

    # retencja dziennika: czy dziennik w ogóle sięga 30 dni wstecz?
    try {
        $oldest = (Get-WinEvent -LogName $logEntry.Log -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated
        if ($oldest -gt $Since) {
            Add-Finding "Event Viewer" "Info" "Dziennik $($logEntry.Log) obejmuje tylko okres od $oldest" "Starsze zdarzenia zostały nadpisane (rotacja) albo dziennik wyczyszczono - skaner nie widzi tego, co działo się wcześniej." "Najstarsze zdarzenie: $oldest; skan obejmuje od: $Since"
        }
    } catch {}

    $acceptedEvents = 0
    foreach ($ev in $events) {
        # rejestracja plików NIEZALEŻNIE od filtra wyświetlania (nazwa procesu nie musi pasować do wzorca)
        if ($ev.Id -eq 4688) {
            $script:Count4688++
            $np = $null
            try { $np = [string]$ev.Properties[5].Value } catch {}
            if ($np -and -not $seen4688.ContainsKey($np.ToLower())) {
                $seen4688[$np.ToLower()] = $true
                if ($np -notlike "$env:SystemRoot\*" -and $np -notlike "$env:ProgramFiles\*" -and $np -notlike "${env:ProgramFiles(x86)}\*") {
                    Register-File $np "Event 4688 (uruchomienie procesu spoza Windows/Program Files) $($ev.TimeCreated)"
                }
            }
        }
        if ($ev.Id -eq 7045) {
            $img = $null
            try { $img = [string]$ev.Properties[1].Value } catch {}
            $ipe = Get-ExePathFromCommand (Resolve-DriverPath $img)
            if ($ipe) {
                $leaf = ''
                try { $leaf = [IO.Path]::GetFileNameWithoutExtension($ipe) } catch {}
                if ($ipe -match $SuspiciousPattern -or $ipe -match $OddPathPattern -or ($leaf -and $VulnDrivers.ContainsKey($leaf))) {
                    Register-File $ipe "Event 7045 (instalacja usługi/sterownika) $($ev.TimeCreated)"
                }
            }
        }

        if ($acceptedEvents -ge 200) { continue }
        $fullMsg = ([string]$ev.Message) -replace '\s+', ' '

        if ($ev.Id -eq 4688 -and $fullMsg -notmatch $SuspiciousPattern -and $fullMsg -notmatch $OddPathPattern) { continue }
        if ($ev.Id -eq 7045 -and $fullMsg -notmatch $SuspiciousPattern -and $fullMsg -notmatch $OddPathPattern -and $fullMsg -notmatch $vulnNamesRx) { continue }
        if ($ev.Id -eq 4104 -and ($fullMsg -match [regex]::Escape($script:ScannerScriptMarker) -or $fullMsg -notmatch ($SuspiciousPattern + '|EncodedCommand|FromBase64String|DownloadString|VirtualProtect|WriteProcessMemory|CreateRemoteThread'))) { continue }

        $acceptedEvents++
        $severity = "Info"
        if ($ev.Id -in @(4697,3076,3077,5001,5007,1117,4688,4104,7045)) { $severity = "Średni" }
        if ($ev.Id -in @(1102,104,5038,1116)) { $severity = "Wysoki" }
        if ($severity -eq "Info" -and $fullMsg -match $SuspiciousPattern) { $severity = "Średni" }

        $message = $fullMsg
        if ($message.Length -gt 350) { $message = $message.Substring(0, 350) + "..." }
        Add-Finding "Event Viewer" $severity "Zdarzenie Windows ID $($ev.Id)" "Sprawdź kontekst i korelację z innymi artefaktami." "Log: $($logEntry.Log); ID: $($ev.Id); Data: $($ev.TimeCreated); RecordID: $($ev.RecordId); Szczegóły: $message"
    }
}

if ($IsAdmin -and $script:Count4688 -eq 0) {
    Add-Finding "Event Viewer" "Info" "Brak zdarzeń 4688 (tworzenie procesu) w dzienniku Security" "Audyt 'Tworzenie procesu' jest domyślnie wyłączony - bez niego dziennik zdarzeń nie zawiera historii uruchomionych programów (luka widoczności). Włącz: Zasady inspekcji -> Śledzenie szczegółowe -> Inspekcja tworzenia procesu." "Zdarzeń 4688 w ostatnich 30 dniach: 0"
}

# =====================================================================
# 2. POWERSHELL - HISTORIA PSREADLINE (wszyscy użytkownicy + VS Code)
# =====================================================================
Write-Step "Analiza historii PowerShell..."

try {
    $HistoryPaths = New-Object System.Collections.Generic.List[string]
    foreach ($up in $UserProfiles) {
        $found = $false
        foreach ($hn in @('ConsoleHost_history.txt', 'Visual Studio Code Host_history.txt')) {
            $hp = Join-Path $up "AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\$hn"
            if (Test-Path -LiteralPath $hp) { $HistoryPaths.Add($hp); $found = $true }
        }
        if (-not $found) {
            $sevNo = "Info"; if ($up -eq $env:USERPROFILE) { $sevNo = "Średni" }
            Add-Finding "PowerShell" $sevNo "Brak historii PSReadLine ($up)" "Plik nie istnieje lub historia została wyczyszczona / wyłączona." "$up\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
        }
        # profil PowerShell wyłączający zapis historii
        foreach ($pf in @("$up\Documents\WindowsPowerShell\profile.ps1", "$up\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1", "$up\Documents\PowerShell\profile.ps1", "$up\Documents\PowerShell\Microsoft.PowerShell_profile.ps1")) {
            if ((Test-Path -LiteralPath $pf) -and (Select-String -LiteralPath $pf -Pattern 'HistorySaveStyle|SaveNothing|Set-PSReadLineOption' -Quiet)) {
                Add-Finding "PowerShell" "Średni" "Profil PowerShell modyfikuje zapis historii" "Profil zawiera Set-PSReadLineOption / HistorySaveStyle - historia poleceń może być wyłączona." "Plik: $pf"
            }
        }
    }

    $Patterns = @("EncodedCommand","FromBase64String","DownloadString","Invoke-Expression","Add-Type","Reflection","VirtualProtect","WriteProcessMemory","CreateRemoteThread","Start-Process","Clear-EventLog","wevtutil","deletejournal","Set-MpPreference","Add-MpPreference","keyauth","Invoke-WebRequest","curl ","bitsadmin","certutil","flushdns","Clear-RecycleBin","cipher /w","sdelete","fsutil usn","Remove-Item","Stop-Service","sc stop","reg delete","Set-ExecutionPolicy")
    $HighPatterns = @("Clear-EventLog","wevtutil","deletejournal","Set-MpPreference","Add-MpPreference")
    $LowPatterns  = @("Start-Process","Invoke-WebRequest","curl ","Add-Type","flushdns","Remove-Item","Stop-Service","sc stop","reg delete","Set-ExecutionPolicy")

    foreach ($HistoryPath in $HistoryPaths) {
        $History = @(Get-Content -LiteralPath $HistoryPath -ErrorAction Stop)
        foreach ($pattern in $Patterns) {
            $foundLines = @($History | Select-String -Pattern $pattern -SimpleMatch)
            if ($foundLines.Count -gt 0) {
                $sev = "Średni"
                if ($pattern -in $LowPatterns) { $sev = "Niski" }
                if ($pattern -in $HighPatterns) { $sev = "Wysoki" }
                $sample = ($foundLines | Select-Object -First 3 | ForEach-Object { $_.Line.Trim() }) -join ' | '
                if ($sample.Length -gt 300) { $sample = $sample.Substring(0, 300) + "..." }
                Add-Finding "PowerShell" $sev "Polecenia pasujące do wzorca: $pattern" "Sprawdź kontekst. Samo wystąpienie nie świadczy o użyciu cheata." "Dopasowań: $($foundLines.Count); Przykłady: $sample; Plik: $HistoryPath"
            }
        }
        foreach ($line in ($History | Select-String -Pattern $SuspiciousPattern | Select-Object -First 20)) {
            Add-Finding "PowerShell" "Średni" "Polecenie z podejrzaną frazą" "Fraza z listy wskaźników w historii poleceń." "$($line.Line.Trim())   [plik: $HistoryPath]"
            $exe = Get-ExePathFromCommand $line.Line
            if ($exe) { Register-File $exe "wzmianka w historii PowerShell" }
        }
        Add-Finding "PowerShell" "Info" "Odczytano historię PSReadLine" "Historia może nie obejmować wszystkich poleceń (cmd.exe i ISE nie zapisują jej tutaj)." "Liczba linii: $($History.Count); Plik: $HistoryPath"
    }
} catch {
    Add-Finding "PowerShell" "Info" "Nie można odczytać historii PowerShell" "Sprawdź uprawnienia do pliku." "$($_.Exception.Message)"
}

# =====================================================================
# 3. PREFETCH
# =====================================================================
Write-Step "Analiza Prefetch..."

try {
    $PrefetchPath = "$env:SystemRoot\Prefetch"
    if (Test-Path -LiteralPath $PrefetchPath) {
        $PrefetchFiles = @(Get-ChildItem -LiteralPath $PrefetchPath -Filter "*.pf" -File -ErrorAction Stop)
        Add-Finding "Prefetch" "Info" "Odczytano artefakty Prefetch" "Prefetch nie jest kompletną historią uruchomień. Skaner ocenia tylko nazwy plików .pf (program uruchomiony pod zmienioną nazwą nie zostanie tu rozpoznany)." "Liczba plików PF: $($PrefetchFiles.Count)"
        if ($PrefetchFiles.Count -eq 0) {
            Add-Finding "Prefetch" "Średni" "Folder Prefetch jest pusty" "Możliwe czyszczenie lub wyłączona usługa SysMain / Prefetcher." "$PrefetchPath"
        }
        foreach ($pf in $PrefetchFiles) {
            if ($pf.Name -match $SuspiciousPattern -or $pf.Name -match ($CheatToolPattern -replace ' ', '')) {
                Add-Finding "Prefetch" "Średni" "Prefetch pasuje do wzorca: $($pf.Name)" "Zweryfikuj plik, hash i inne artefakty. Nazwa nie jest dowodem użycia." "Plik: $($pf.Name); Utworzony (pierwsze uruchomienie): $($pf.CreationTime); Modyfikacja (ostatnie uruchomienie): $($pf.LastWriteTime)"
            }
        }
    } else {
        Add-Finding "Prefetch" "Średni" "Brak folderu Prefetch" "Prefetch może być wyłączony lub folder usunięty." "$PrefetchPath"
    }
} catch {
    Add-Finding "Prefetch" "Info" "Nie udało się odczytać Prefetch" "Uruchom jako Administrator." "$($_.Exception.Message)"
}

# =====================================================================
# 4. ARTEFAKTY URUCHOMIEŃ: UserAssist, MUICache, Compatibility Assistant, Amcache
#    (dla KAŻDEGO załadowanego profilu użytkownika - HKU\<SID>, nie tylko HKCU)
# =====================================================================
Write-Step "Analiza UserAssist / MUICache / Compatibility Assistant / Amcache..."

foreach ($ur in $UserRegRoots) {

# UserAssist
try {
    $uaRoot = "$($ur.Root)\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
    $uaCount = 0
    foreach ($g in Get-ChildItem -LiteralPath $uaRoot -ErrorAction Stop) {
        $k = Get-Item -LiteralPath (Join-Path $g.PSPath 'Count') -ErrorAction SilentlyContinue
        if (-not $k) { continue }
        foreach ($vn in $k.GetValueNames()) {
            $uaCount++
            $dec = ConvertFrom-Rot13 $vn
            if ($dec -match $SuspiciousPattern -or $dec -match ($CheatToolPattern -replace ' ', '')) {
                $data = $k.GetValue($vn)
                $runs = $null; $last = $null
                if ($data -is [byte[]] -and $data.Length -ge 68) {
                    $runs = [BitConverter]::ToInt32($data, 4)
                    try { $last = [DateTime]::FromFileTime([BitConverter]::ToInt64($data, 60)) } catch {}
                }
                Add-Finding "UserAssist" "Średni" "Uruchomiony program o podejrzanej nazwie" "UserAssist zapisuje programy uruchamiane przez użytkownika (Eksplorator)." "Ścieżka: $dec; Liczba uruchomień: $runs; Ostatnie uruchomienie: $last; SID: $($ur.Sid)"
                Register-File $dec "UserAssist (uruchamiany, $runs razy)"
            }
        }
    }
    Add-Finding "UserAssist" "Info" "Odczytano UserAssist" "Wartości są kodowane ROT13 - zostały zdekodowane." "Liczba wpisów: $uaCount; SID: $($ur.Sid)"
} catch {
    Add-Finding "UserAssist" "Info" "Nie udało się odczytać UserAssist" "Sprawdź uprawnienia." "$($_.Exception.Message)"
}

# MUICache
try {
    $mui = Get-Item -LiteralPath "$($ur.Classes)\Local Settings\Software\Microsoft\Windows\Shell\MuiCache" -ErrorAction Stop
    foreach ($vn in $mui.GetValueNames()) {
        if ($vn -notmatch '^[A-Za-z]:\\') { continue }
        $pathOnly = $vn -replace '\.(FriendlyAppName|ApplicationCompany)$', ''
        if ($pathOnly -match $SuspiciousPattern -or $pathOnly -match ($CheatToolPattern -replace ' ', '')) {
            Add-Finding "MUICache" "Średni" "Wpis MUICache o podejrzanej nazwie" "MUICache zapisuje programy uruchamiane przez powłokę." "Ścieżka: $pathOnly; Nazwa: $($mui.GetValue($vn)); SID: $($ur.Sid)"
            Register-File $pathOnly "MUICache"
        }
    }
} catch {}

# Compatibility Assistant Store
try {
    $cas = Get-Item -LiteralPath "$($ur.Root)\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store" -ErrorAction Stop
    foreach ($vn in $cas.GetValueNames()) {
        if ($vn -match $SuspiciousPattern -or $vn -match ($CheatToolPattern -replace ' ', '')) {
            Add-Finding "Compat Assistant" "Średni" "Wpis Compatibility Assistant o podejrzanej nazwie" "Zapis świadczy o uruchomieniu programu w przeszłości." "Ścieżka: $vn; SID: $($ur.Sid)"
            Register-File $vn "Compatibility Assistant Store"
        } elseif ($vn -match $OddPathPattern -and $vn -match '\.exe$') {
            Register-File $vn "Compatibility Assistant Store (nietypowa lokalizacja)"
        }
    }
} catch {}

}

# Amcache
try {
    $AmcachePath = "$env:SystemRoot\AppCompat\Programs\Amcache.hve"
    if (Test-Path -LiteralPath $AmcachePath) {
        $file = Get-Item -LiteralPath $AmcachePath -Force -ErrorAction Stop
        Add-Finding "Amcache" "Info" "Znaleziono bazę Amcache" "Baza jest binarna (do pełnej analizy użyj AmcacheParser). Obecność nie potwierdza uruchomienia." "Ścieżka: $AmcachePath; Rozmiar: $($file.Length); Modyfikacja: $($file.LastWriteTime)"
    } else {
        Add-Finding "Amcache" "Średni" "Brak pliku Amcache.hve" "Plik zwykle istnieje w systemie - mógł zostać usunięty." "$AmcachePath"
    }
} catch {
    Add-Finding "Amcache" "Info" "Nie udało się sprawdzić Amcache" "Sprawdź dostęp do pliku." "$($_.Exception.Message)"
}

# =====================================================================
# 5. BAM + AppCompatCache
# =====================================================================
Write-Step "Analiza BAM i AppCompatCache..."

try {
    $BamPath = "HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"
    if (Test-Path -LiteralPath $BamPath) {
        $BamCount = 0
        foreach ($userKey in Get-ChildItem -LiteralPath $BamPath -ErrorAction Stop) {
            $props = Get-ItemProperty -LiteralPath $userKey.PSPath -ErrorAction SilentlyContinue
            if (-not $props) { continue }
            foreach ($property in $props.PSObject.Properties) {
                if ($property.Name -match '^PS' -or $property.Name -in @('Version','SequenceNumber')) { continue }
                $BamCount++
                $last = $null
                if ($property.Value -is [byte[]] -and $property.Value.Length -ge 8) {
                    try { $last = [DateTime]::FromFileTime([BitConverter]::ToInt64($property.Value, 0)) } catch {}
                }
                if ($last -and $last -lt $Since) { continue }
                $real = Convert-DevicePath $property.Name
                if ($real -match $SuspiciousPattern -or $real -match ($CheatToolPattern -replace ' ', '')) {
                    Add-Finding "BAM" "Średni" "Wpis BAM o podejrzanej nazwie" "BAM wskazuje na uruchomienie programu. Porównaj z Prefetch i USN." "Plik: $real; Ostatnie uruchomienie: $last; SID: $($userKey.PSChildName)"
                    Register-File $real "BAM (ostatnie uruchomienie $last)"
                } elseif ($real -match '\\(Temp|Downloads)\\' -and $real -match '\.exe$') {
                    Add-Finding "BAM" "Niski" "Program uruchomiony z Temp/Downloads" "Sprawdź plik w analizie szczegółowej." "Plik: $real; Ostatnie uruchomienie: $last"
                    Register-File $real "BAM (uruchomiony z Temp/Downloads, $last)"
                }
            }
        }
        Add-Finding "BAM" "Info" "Odczytano wpisy BAM" "BAM to ślad aktywności - porównuj z innymi artefaktami." "Liczba wpisów: $BamCount"
    }
} catch {
    Add-Finding "BAM" "Info" "Nie udało się odczytać BAM" "Brak dostępu lub inna wersja Windows." "$($_.Exception.Message)"
}

try {
    $CompatPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache"
    if (Test-Path -LiteralPath $CompatPath) {
        Add-Finding "AppCompatCache" "Info" "Znaleziono AppCompatCache (ShimCache)" "Dane binarne - do pełnej analizy użyj AppCompatCacheParser. Nie jest dowodem uruchomienia." "Ścieżka rejestru: $CompatPath"
    }
} catch {}

# =====================================================================
# 6. USN JOURNAL (wszystkie dyski NTFS)
# =====================================================================
Write-Step "Sprawdzanie USN Journal..."

try {
    $ntfsDrives = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -in @('Fixed','Removable') -and $_.DriveFormat -eq 'NTFS' } | ForEach-Object { $_.Name.TrimEnd('\') })
    if ($ntfsDrives.Count -eq 0) { $ntfsDrives = @($env:SystemDrive) }
    foreach ($ud in $ntfsDrives) {
        $UsnResult = & fsutil.exe usn queryjournal $ud 2>&1
        if ($LASTEXITCODE -eq 0) {
            Add-Finding "USN Journal" "Info" "Dziennik USN jest dostępny ($ud)" "Może zawierać tworzenie/usuwanie/zmiany nazw plików. Nie jest kompletną historią." (($UsnResult | Out-String).Trim())
            if ($DeepUsn) {
                Write-Host "    czytanie dziennika USN $ud (to może potrwać)..." -ForegroundColor DarkGray
                # dziennik jest czytany od najstarszego wpisu - dlatego bierzemy OSTATNIE trafienia (najnowsze), nie pierwsze
                $usnAll = @(& fsutil.exe usn readjournal $ud csv 2>$null | Select-String -Pattern ($SuspiciousPattern + '|\.(exe|dll|sys|asi)"?,.*(delete|usun|usuw)'))
                $usnSusp = @($usnAll | Where-Object { $_.Line -match $SuspiciousPattern } | Select-Object -Last 60)
                foreach ($u in $usnSusp) {
                    $sev = "Niski"
                    if ($u.Line -match 'delete|usuni|usuw|rename|zmiana nazwy') { $sev = "Średni" }
                    Add-Finding "USN Journal" $sev "Wpis USN o podejrzanej nazwie pliku ($ud)" "Dziennik USN pokazuje operację na pliku (utworzenie/usunięcie/zmiana nazwy)." $u.Line.Trim()
                }
                # usunięte pliki wykonywalne o NIEPODEJRZANYCH nazwach (program po zmianie nazwy)
                $usnDel = @($usnAll | Where-Object { $_.Line -notmatch $SuspiciousPattern -and $_.Line -match '\.(exe|dll|sys|asi)"?,' -and $_.Line -match 'delete|usun|usuw' } | Select-Object -Last 40)
                if ($usnDel.Count -gt 0) {
                    Add-Finding "USN Journal" "Niski" "Usunięte pliki wykonywalne w USN ($ud) - ostatnie $($usnDel.Count)" "Pliki .exe/.dll/.sys/.asi usunięte z dysku, także te o niewinnie wyglądających nazwach. Sprawdź, czy któryś z nich nie był cheatem pod zmienioną nazwą." (($usnDel | ForEach-Object { $_.Line.Trim() }) -join "`n")
                }
            }
        } else {
            Add-Finding "USN Journal" "Średni" "Nie udało się odczytać USN Journal ($ud)" "Sprawdź Administratora i NTFS. Dziennik mógł zostać usunięty." (($UsnResult | Out-String).Trim())
        }
    }
} catch {
    Add-Finding "USN Journal" "Info" "Błąd odczytu USN Journal" "Sprawdź dostęp do fsutil." "$($_.Exception.Message)"
}

# =====================================================================
# 7. PROCESY (podpisy, lokalizacje) + MODUŁY W PROCESACH GRY
# =====================================================================
Write-Step "Analiza procesów i modułów w procesach gry..."

try {
    $noPathOk = @('System','System Idle Process','Idle','Registry','Memory Compression','MemCompression','Secure System','vmmem','vmmemWSL','Unknown')
    foreach ($p in (Get-CimInstance Win32_Process -ErrorAction Stop)) {
        if ([string]::IsNullOrWhiteSpace($p.ExecutablePath)) {
            if ($IsAdmin -and $p.Name -notin $noPathOk) {
                Add-Finding "Procesy" "Niski" "Proces bez ścieżki pliku: $($p.Name)" "Przy uprawnieniach administratora ścieżka powinna być dostępna. Może to być proces z usuniętym plikiem lub chroniony." "Proces: $($p.Name); PID: $($p.ProcessId); Rodzic PID: $($p.ParentProcessId); Linia poleceń: $($p.CommandLine)"
            }
            continue
        }
        $path = $p.ExecutablePath
        $oddPath = ($path -match $OddPathPattern)
        $nameMatch = ($p.Name -match $SuspiciousPattern -or $path -match $SuspiciousPattern -or $p.Name -match ($CheatToolPattern -replace ' ', ''))
        $cmdLine = [string]$p.CommandLine
        $cmdMatch = ($cmdLine -match $SuspiciousPattern -or $cmdLine -match $CheatToolPattern -or $cmdLine -match 'EncodedCommand|FromBase64String|DownloadString|VirtualProtect|WriteProcessMemory|CreateRemoteThread|noclip|godmode|dumper|stopper')
        if ($cmdMatch) {
            Add-Finding "Procesy" "Średni" "Podejrzane argumenty procesu: $($p.Name)" "Sama linia poleceń nie przesądza o nadużyciu; zweryfikuj interpreter i wskazany skrypt/plik." "PID: $($p.ProcessId); Plik: $path; CommandLine: $cmdLine"
            Register-File $path "proces z podejrzaną linią poleceń"
            $scriptRef = [regex]::Match($cmdLine, '(?i)([A-Z]:\\[^"]+?\.(?:ps1|py|js|vbs|bat|cmd|hta|wsf|jar|dll|exe))')
            if ($scriptRef.Success -and (Test-Path -LiteralPath $scriptRef.Groups[1].Value -PathType Leaf)) {
                Register-File $scriptRef.Groups[1].Value "plik wskazany w CommandLine podejrzanego procesu"
            }
        }
        # podpis sprawdzany dla KAŻDEGO procesu (także z Windows i Program Files) - z pamięcią podręczną
        if (-not $script:ProcSigCache.ContainsKey($path)) { $script:ProcSigCache[$path] = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue }
        $signature = $script:ProcSigCache[$path]
        if (-not $signature) { continue }
        $notValid = ($signature.Status -ne "Valid")
        if (-not ($notValid -or $oddPath -or $nameMatch -or $cmdMatch)) { continue }

        $reasons = @()
        if ($notValid)  { $reasons += "podpis: $($signature.Status)" }
        if ($oddPath)   { $reasons += "nietypowa lokalizacja" }
        if ($nameMatch) { $reasons += "nazwa pasuje do wzorca" }
        if ($cmdMatch) { $reasons += "podejrzana linia poleceń" }
        $sev = "Info"
        if ($nameMatch -or $cmdMatch -or ($oddPath -and $notValid)) { $sev = "Średni" }
        elseif ($notValid) { if ($path -like "$env:SystemRoot\*") { $sev = "Średni" } else { $sev = "Niski" } }

        Add-Finding "Procesy" $sev "Proces: $($reasons -join ', ')" "Sprawdź źródło pliku, podpis, hash i proces nadrzędny. Brak podpisu nie dowodzi złośliwości." "Proces: $($p.Name); PID: $($p.ProcessId); Rodzic PID: $($p.ParentProcessId); Ścieżka: $path; Linia poleceń: $($p.CommandLine)"
        if ($sev -ne "Info") { Register-File $path "działający proces ($($reasons -join ', '))" }
    }
} catch {
    Add-Finding "Procesy" "Info" "Błąd analizy procesów" "Sprawdź uprawnienia." "$($_.Exception.Message)"
}

# tytuły okien - program uruchomiony pod zmienioną nazwą zdradza się oknem (np. "Cheat Engine 7.5")
try {
    foreach ($wp in (Get-Process -ErrorAction SilentlyContinue)) {
        $title = [string]$wp.MainWindowTitle
        if ($title -and ($title -match $SuspiciousPattern -or $title -match $CheatToolPattern)) {
            $wpath = $null; try { $wpath = $wp.Path } catch {}
            Add-Finding "Procesy" "Średni" "Okno o podejrzanym tytule: $title" "Tytuł okna pasuje do listy wskaźników - nawet jeśli plik ma niewinną nazwę." "Proces: $($wp.ProcessName); PID: $($wp.Id); Ścieżka: $wpath; Tytuł okna: $title"
            if ($wpath) { Register-File $wpath "działający proces (tytuł okna: $title)" }
        }
    }
} catch {}

# moduły (DLL) załadowane do procesów gry - wykrywanie wstrzykniętych bibliotek
try {
    $gameProcs = @(Get-Process | Where-Object { $_.ProcessName -match '^(GTA5|FiveM)' })
    if ($gameProcs.Count -eq 0) {
        Add-Finding "Moduły gry" "Info" "Gra / FiveM nie jest uruchomiona" "Uruchom skan przy włączonej grze, aby sprawdzić wstrzyknięte moduły (DLL). Biblioteka wstrzyknięta i wyładowana przed skanem jest niewidoczna." ""
    }
    $sigCache = @{}
    foreach ($gp in $gameProcs) {
        $mods = $null
        try { $mods = $gp.Modules } catch { Add-Finding "Moduły gry" "Info" "Brak dostępu do modułów procesu $($gp.ProcessName)" "Uruchom jako Administrator (64-bitowy PowerShell)." "PID: $($gp.Id)"; continue }
        $modCount = 0
        foreach ($m in $mods) {
            $mp = $m.FileName
            if (-not $mp) { continue }
            # moduły z katalogu Windows: pomijamy tylko te z ważnym podpisem (podmieniona biblioteka systemowa jest wykrywana)
            if ($mp -like "$env:SystemRoot\*") {
                if (-not $sigCache.ContainsKey($mp)) { $sigCache[$mp] = (Get-AuthenticodeSignature -LiteralPath $mp -ErrorAction SilentlyContinue).Status }
                if ($sigCache[$mp] -and $sigCache[$mp] -ne 'Valid') {
                    Add-Finding "Moduły gry" "Średni" "Moduł z katalogu Windows bez ważnego podpisu w procesie $($gp.ProcessName)" "Biblioteka leży w katalogu Windows, ale nie ma ważnego podpisu - możliwa podmiana lub podszycie." "Proces: $($gp.ProcessName); PID: $($gp.Id); Moduł: $mp; Podpis: $($sigCache[$mp])"
                    Register-File $mp "moduł załadowany do $($gp.ProcessName) (podpis: $($sigCache[$mp]))"
                }
                continue
            }
            $modCount++
            $inGame = ($mp -like "$FiveMApp\*")
            foreach ($gd in $GtaDirs) { if ($mp -like "$gd\*") { $inGame = $true } }
            $nameMatch = ($m.ModuleName -match $SuspiciousPattern)
            $inPlugins = ($mp -like "$FiveMApp\plugins\*")
            if (-not $sigCache.ContainsKey($mp)) { $sigCache[$mp] = (Get-AuthenticodeSignature -LiteralPath $mp -ErrorAction SilentlyContinue).Status }
            $st = $sigCache[$mp]
            $odd = ($mp -match $OddPathPattern)
            $moduleHash = ''
            if ($inGame -or $nameMatch -or $inPlugins -or $odd -or $st -ne 'Valid') {
                try { $moduleHash = (Get-FileHash -LiteralPath $mp -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
            }
            if ($inGame -or $nameMatch -or $inPlugins -or $odd -or $st -ne 'Valid') {
                $abnormal = ($nameMatch -or $inPlugins -or $odd -or $st -ne 'Valid')
                $sev = "Info"
                if ($abnormal) { $sev = "Niski" }
                if ($nameMatch -or $inPlugins -or ($odd -and $st -ne 'Valid')) { $sev = "Średni" }
                $title = if ($abnormal) { "Podejrzany moduł w procesie $($gp.ProcessName)" } else { "Moduł gry: $($m.ModuleName)" }
                Add-Finding "Moduły gry" $sev $title "Sprawdzono podpis i SHA256. Ważny podpis nie gwarantuje bezpieczeństwa; brak podpisu sam w sobie nie dowodzi nadużycia." "Proces: $($gp.ProcessName); PID: $($gp.Id); Moduł: $mp; Podpis: $st; SHA256: $moduleHash"
                if ($abnormal) { Register-File $mp "moduł załadowany do $($gp.ProcessName) (podpis: $st)" }
            }
        }
        Add-Finding "Moduły gry" "Info" "Przeanalizowano moduły procesu $($gp.ProcessName)" "Moduły z katalogu Windows z ważnym podpisem pominięto." "PID: $($gp.Id); Moduły spoza Windows: $modCount"
    }
} catch {
    Add-Finding "Moduły gry" "Info" "Błąd analizy modułów gry" "Sprawdź uprawnienia." "$($_.Exception.Message)"
}

# =====================================================================
# 8. USŁUGI, ZADANIA HARMONOGRAMU, AUTOSTART
# =====================================================================
Write-Step "Analiza usług, zadań harmonogramu i autostartu..."

try {
    foreach ($service in (Get-CimInstance Win32_Service -ErrorAction Stop)) {
        $servicePath = [Environment]::ExpandEnvironmentVariables([string]$service.PathName)
        if ($servicePath -match $OddPathPattern -or $servicePath -match $SuspiciousPattern) {
            Add-Finding "Usługi" "Średni" "Usługa wskazuje na nietypową lokalizację/nazwę pliku" "Zweryfikuj plik, podpis, konfigurację i czas instalacji." "Usługa: $($service.Name); Stan: $($service.State); Start: $($service.StartMode); Ścieżka: $servicePath"
            Register-File (Get-ExePathFromCommand $servicePath) "usługa $($service.Name)"
        }
    }
    $Critical = @("EventLog","SysMain","DPS","PcaSvc","Appinfo")
    foreach ($name in @("EventLog","SysMain","DiagTrack","DPS","PcaSvc","DusmSvc","Appinfo")) {
        $s = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction SilentlyContinue
        if ($s) {
            $sev = "Info"
            if ($name -in $Critical -and ($s.State -ne "Running" -or $s.StartMode -eq "Disabled")) { $sev = "Średni" }
            Add-Finding "Usługi" $sev "Stan kontrolowanej usługi: $($s.Name)" "Usługi diagnostyczne bywają wyłączane, by ograniczyć ślady." "Usługa: $($s.Name); Stan: $($s.State); Start: $($s.StartMode)"
        }
    }
} catch {
    Add-Finding "Usługi" "Info" "Nie udało się przeanalizować usług" "Sprawdź uprawnienia." "$($_.Exception.Message)"
}

# zadania harmonogramu: także \Microsoft\* (podszywanie się pod zadania systemowe), z rozwinięciem zmiennych %...%
try {
    foreach ($task in (Get-ScheduledTask -ErrorAction Stop)) {
        $isMs = ($task.TaskPath -like '\Microsoft\*')
        foreach ($a in $task.Actions) {
            $cmd = [Environment]::ExpandEnvironmentVariables("$($a.Execute) $($a.Arguments)")
            $hit = ($cmd -match $SuspiciousPattern)
            if (-not $isMs) {
                $hit = ($hit -or ($cmd -match $OddPathPattern))
            } else {
                $tp = Get-ExePathFromCommand $cmd
                if ($tp -and $tp -notlike "$env:SystemRoot\*" -and $tp -notlike "$env:ProgramFiles*" -and $tp -notlike "${env:ProgramFiles(x86)}*" -and $tp -notlike "$env:ProgramData\Microsoft\Windows Defender\*") { $hit = $true }
            }
            if ($hit) {
                Add-Finding "Harmonogram zadań" "Średni" "Zadanie uruchamia plik z nietypowej lokalizacji" "Zadania bywają używane do utrzymania (persistence). Zadania w \Microsoft\ są sprawdzane pod kątem podszywania." "Zadanie: $($task.TaskPath)$($task.TaskName); Polecenie: $cmd"
                Register-File (Get-ExePathFromCommand $cmd) "zadanie harmonogramu $($task.TaskName)"
            }
        }
    }
} catch {}

try {
    $runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run')
    foreach ($ur in $UserRegRoots) {
        $runKeys += "$($ur.Root)\Software\Microsoft\Windows\CurrentVersion\Run"
        $runKeys += "$($ur.Root)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
        $runKeys += "$($ur.Root)\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
    }
    foreach ($rk in $runKeys) {
        $props = Get-ItemProperty -LiteralPath $rk -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($pr in $props.PSObject.Properties) {
            if ($pr.Name -match '^PS') { continue }
            $cmd = [Environment]::ExpandEnvironmentVariables([string]$pr.Value)
            if ($cmd -match $OddPathPattern -or $cmd -match $SuspiciousPattern) {
                $sev = "Niski"; if ($cmd -match $SuspiciousPattern) { $sev = "Średni" }
                Add-Finding "Autostart" $sev "Wpis autostartu z nietypową lokalizacją/nazwą" "Sprawdź plik w analizie szczegółowej." "Klucz: $rk; Nazwa: $($pr.Name); Polecenie: $cmd"
                Register-File (Get-ExePathFromCommand $cmd) "autostart ($($pr.Name))"
            }
        }
    }
    $startupDirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")
    foreach ($up in $UserProfiles) { $startupDirs += "$up\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" }
    foreach ($sf in $startupDirs) {
        foreach ($f in (Get-ChildItem -LiteralPath $sf -File -Force -ErrorAction SilentlyContinue)) {
            if ($f.Name -eq 'desktop.ini') { continue }
            $sev = "Info"; if ($f.Name -match $SuspiciousPattern) { $sev = "Średni" }
            Add-Finding "Autostart" $sev "Plik w folderze Autostart: $($f.Name)" "Sprawdź cel skrótu / zawartość." "Ścieżka: $($f.FullName); Zmodyfikowany: $($f.LastWriteTime)"
            if ($f.Extension -in $PeExt + $ScriptExt) { Register-File $f.FullName "folder Autostart" }
        }
    }
} catch {}

# dodatkowe miejsca persystencji: IFEO (Debugger), Winlogon, AppInit_DLLs, subskrypcje WMI
try {
    foreach ($k in (Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue)) {
        $dbg = (Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).Debugger
        if ($dbg) {
            Add-Finding "Autostart" "Średni" "IFEO: ustawiony Debugger dla $($k.PSChildName)" "Image File Execution Options pozwala podmienić uruchamiany program innym plikiem." "Program: $($k.PSChildName); Debugger: $dbg"
            Register-File (Get-ExePathFromCommand $dbg) "autostart (IFEO Debugger dla $($k.PSChildName))"
        }
    }
    $wl = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($wl) {
        if ($wl.Shell -and $wl.Shell -notmatch '^explorer\.exe$') {
            Add-Finding "Autostart" "Wysoki" "Winlogon: nietypowa wartość Shell" "Domyślnie Shell = explorer.exe." "Shell: $($wl.Shell)"
            Register-File (Get-ExePathFromCommand $wl.Shell) "autostart (Winlogon Shell)"
        }
        $uiDefault = '^' + [regex]::Escape("$env:SystemRoot\system32\userinit.exe") + ',?$'
        if ($wl.Userinit -and $wl.Userinit.Trim() -notmatch $uiDefault) {
            Add-Finding "Autostart" "Wysoki" "Winlogon: nietypowa wartość Userinit" "Domyślnie Userinit = C:\Windows\system32\userinit.exe," "Userinit: $($wl.Userinit)"
            foreach ($u in ($wl.Userinit -split ',')) { Register-File (Get-ExePathFromCommand $u) "autostart (Winlogon Userinit)" }
        }
    }
    foreach ($aik in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows')) {
        $ai = (Get-ItemProperty -LiteralPath $aik -ErrorAction SilentlyContinue).AppInit_DLLs
        if ($ai -and $ai.Trim()) {
            Add-Finding "Autostart" "Średni" "AppInit_DLLs: biblioteki ładowane do każdego procesu GUI" "Mechanizm bywa używany do wstrzykiwania bibliotek." "Klucz: $aik; AppInit_DLLs: $ai"
            foreach ($d in ($ai -split '[,\s]+')) { if ($d) { Register-File $d "autostart (AppInit_DLLs)" } }
        }
    }
    foreach ($cn in @('CommandLineEventConsumer','ActiveScriptEventConsumer')) {
        foreach ($c in (Get-CimInstance -Namespace 'root\subscription' -ClassName $cn -ErrorAction SilentlyContinue)) {
            Add-Finding "Autostart" "Średni" "Subskrypcja WMI ($cn): $($c.Name)" "Trwałe subskrypcje WMI bywają używane do ukrytego uruchamiania kodu." "Nazwa: $($c.Name); Polecenie: $($c.CommandLineTemplate) $($c.ExecutablePath) $($c.ScriptText)"
            if ($c.ExecutablePath) { Register-File $c.ExecutablePath "autostart (subskrypcja WMI $($c.Name))" }
        }
    }
} catch {}

# =====================================================================
# 9. DNS
# =====================================================================
Write-Step "Analiza pamięci DNS..."

try {
    $DnsEntries = @(Get-DnsClientCache -ErrorAction Stop)
    foreach ($dns in $DnsEntries) {
        if ($dns.Entry -match $DnsPattern) {
            Add-Finding "DNS" "Średni" "Domena z listy wskaźników w pamięci DNS: $($dns.Entry)" "Wskaźnik do dalszej analizy, nie dowód użycia cheata." "Domena: $($dns.Entry); Typ: $($dns.Type); Status: $($dns.Status); TTL: $($dns.TimeToLive)"
        }
    }
    if ($DnsEntries.Count -lt 5) {
        Add-Finding "DNS" "Niski" "Pamięć DNS prawie pusta" "Na używanym komputerze pamięć DNS zwykle ma dziesiątki wpisów. Mało wpisów może oznaczać niedawne ipconfig /flushdns." "Liczba wpisów: $($DnsEntries.Count)"
    }
    Add-Finding "DNS" "Info" "Zakończono analizę pamięci DNS" "Pamięć DNS nie jest pełną historią zapytań." "Liczba wpisów: $($DnsEntries.Count)"
} catch {
    Add-Finding "DNS" "Info" "Nie udało się odczytać pamięci DNS" "Sprawdź dostępność usługi DNS Client." "$($_.Exception.Message)"
}

# plik hosts
try {
    $hosts = Get-Content -LiteralPath "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction Stop | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') }
    foreach ($h in $hosts) {
        $sev = "Info"; if ($h -match $DnsPattern -or $h -match 'cfx\.re|fivem|rockstar|keyauth') { $sev = "Średni" }
        Add-Finding "Plik hosts" $sev "Aktywny wpis w pliku hosts" "Wpisy w hosts mogą przekierowywać lub blokować domeny (np. serwisy anti-cheat)." $h.Trim()
    }
} catch {}

# =====================================================================
# 10. SIEĆ
# =====================================================================
Write-Step "Analiza połączeń sieciowych..."

try {
    $conns = @(Get-NetTCPConnection -State Established -ErrorAction Stop | Where-Object { $_.RemoteAddress -notin @('127.0.0.1','::1') })
    $seen = @{}
    foreach ($c in $conns) {
        $proc = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
        if ($proc) {
            $key = "$($proc.Id)|$($c.RemoteAddress)|$($c.RemotePort)"
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $pp = $null; try { $pp = $proc.Path } catch {}
            $sev = "Info"
            if ($proc.ProcessName -match $SuspiciousPattern -or ($pp -and $pp -match $SuspiciousPattern)) { $sev = "Średni" }
            elseif ($pp -and $pp -match $OddPathPattern) { $sev = "Niski" }
            if ($sev -ne "Info") { Register-File $pp "aktywne połączenie sieciowe ($($c.RemoteAddress):$($c.RemotePort))" }
            Add-Finding "Sieć" $sev "Aktywne połączenie TCP" "Samo połączenie sieciowe jest normalne. Sprawdź proces i zdalny adres, jeśli jest nieoczekiwany." "Proces: $($proc.ProcessName); PID: $($c.OwningProcess); Ścieżka: $pp; Zdalny adres: $($c.RemoteAddress):$($c.RemotePort)"
        }
    }
} catch {
    Add-Finding "Sieć" "Info" "Nie można odczytać połączeń TCP" "Uruchom skrypt ponownie jako administrator." "$($_.Exception.Message)"
}

# =====================================================================
# 11. DEFENDER
# =====================================================================
Write-Step "Sprawdzanie Microsoft Defender..."

try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    if ($mp) {
        if (-not $mp.AntivirusEnabled) {
            Add-Finding "Defender" "Średni" "Antywirus Microsoft Defender jest wyłączony" "Sprawdź, czy inny zaufany antywirus zarządza ochroną." "AntivirusEnabled: $($mp.AntivirusEnabled)"
        }
        if (-not $mp.RealTimeProtectionEnabled) {
            Add-Finding "Defender" "Średni" "Ochrona w czasie rzeczywistym jest wyłączona" "Może to wynikać z konfiguracji lub innego antywirusa." "RealTimeProtectionEnabled: $($mp.RealTimeProtectionEnabled)"
        }
        $threatNames = @{}
        foreach ($th in (Get-MpThreat -ErrorAction SilentlyContinue)) { $threatNames[[string]$th.ThreatID] = $th.ThreatName }
        foreach ($t in (Get-MpThreatDetection -ErrorAction SilentlyContinue)) {
            Add-Finding "Defender" "Wysoki" "Microsoft Defender zarejestrował wykrycie: $($threatNames[[string]$t.ThreatID])" "Zweryfikuj szczegóły w Zabezpieczeniach Windows." "ThreatID: $($t.ThreatID); Zasoby: $($t.Resources -join ', '); Czas: $($t.InitialDetectionTime); Akcja: $($t.ActionSuccess)"
            foreach ($res in $t.Resources) { if ($res -match '([A-Za-z]:\\.*)$') { Register-File $Matches[1] "wykrycie Defendera ($($threatNames[[string]$t.ThreatID]))" } }
        }
        # wykluczenia - częsty sposób ukrywania cheatów przed AV (bez uprawnień admina Defender zwraca tekst "N/A: Must be an administrator...")
        $pref = Get-MpPreference -ErrorAction SilentlyContinue
        if ($pref) {
            foreach ($ex in @($pref.ExclusionPath)) {
                if ($ex -and "$ex" -notmatch '^N/A') {
                    $sev = "Średni"; if ($ex -match $OddPathPattern -or $ex -match $SuspiciousPattern) { $sev = "Wysoki" }
                    Add-Finding "Defender" $sev "Wykluczenie ścieżki w Defenderze" "Wykluczone foldery nie są skanowane. Sprawdź zawartość." "Ścieżka: $ex"
                    if (Test-Path -LiteralPath $ex -PathType Container) {
                        foreach ($f in (Get-ChildItem -LiteralPath $ex -File -Force -Recurse -Depth 2 -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in ($PeExt + $ScriptExt) } | Select-Object -First 60)) { Register-File $f.FullName "folder wykluczony z Defendera" }
                    } else { Register-File $ex "wykluczenie Defendera" }
                }
            }
            foreach ($ex in @($pref.ExclusionProcess)) { if ($ex -and "$ex" -notmatch '^N/A') { Add-Finding "Defender" "Średni" "Wykluczenie procesu w Defenderze" "Wykluczone procesy nie są skanowane." "Proces: $ex" } }
            foreach ($ex in @($pref.ExclusionExtension)) { if ($ex -and "$ex" -notmatch '^N/A') { Add-Finding "Defender" "Średni" "Wykluczenie rozszerzenia w Defenderze" "Wykluczone rozszerzenia nie są skanowane." "Rozszerzenie: $ex" } }
        }
    } else {
        Add-Finding "Defender" "Info" "Brak dostępu do statusu Defendera" "Może być używany inny antywirus lub wymagane są uprawnienia administratora." ""
    }
} catch {
    Add-Finding "Defender" "Info" "Nie udało się odczytać Defendera" "Uruchom jako administrator lub sprawdź, czy Defender jest dostępny." "$($_.Exception.Message)"
}

# =====================================================================
# 12. OPROGRAMOWANIE, STEROWNIKI, TRYB TESTOWY
# =====================================================================
Write-Step "Analiza zainstalowanego oprogramowania, sterowników i konfiguracji rozruchu..."

try {
    $uninstallKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    foreach ($ur in $UserRegRoots) { $uninstallKeys += "$($ur.Root)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" }
    foreach ($app in (Get-ItemProperty -Path $uninstallKeys -ErrorAction SilentlyContinue)) {
        $dn = [string]$app.DisplayName
        if (-not $dn) { continue }
        if ($dn -match $CheatToolPattern -or $dn -match $SuspiciousPattern) {
            Add-Finding "Oprogramowanie" "Średni" "Zainstalowany program: $dn" "Narzędzie używane do modyfikacji pamięci/wstrzykiwania lub o podejrzanej nazwie." "Nazwa: $dn; Wersja: $($app.DisplayVersion); Wydawca: $($app.Publisher); Lokalizacja: $($app.InstallLocation); Data instalacji: $($app.InstallDate)"
            if ($app.InstallLocation -and (Test-Path -LiteralPath $app.InstallLocation -PathType Container)) {
                foreach ($f in (Get-ChildItem -LiteralPath $app.InstallLocation -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -eq '.exe' } | Select-Object -First 5)) { Register-File $f.FullName "zainstalowany program: $dn" }
            }
        } elseif ($dn -match $DebugToolPattern) {
            Add-Finding "Oprogramowanie" "Info" "Zainstalowane narzędzie analityczne: $dn" "Narzędzie debugowania/analizy - samo w sobie nie jest cheatem." "Wersja: $($app.DisplayVersion); Lokalizacja: $($app.InstallLocation)"
        }
    }
    $progBases = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, "$env:LOCALAPPDATA\Programs")
    foreach ($up in $UserProfiles) { $progBases += "$up\AppData\Local\Programs" }
    foreach ($base in ($progBases | Select-Object -Unique)) {
        foreach ($d in (Get-ChildItem -LiteralPath $base -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $CheatToolPattern -or $_.Name -match $SuspiciousPattern })) {
            Add-Finding "Oprogramowanie" "Średni" "Folder programu o podejrzanej nazwie: $($d.Name)" "Sprawdź zawartość folderu." "Ścieżka: $($d.FullName); Utworzony: $($d.CreationTime)"
            foreach ($f in (Get-ChildItem -LiteralPath $d.FullName -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -eq '.exe' } | Select-Object -First 5)) { Register-File $f.FullName "folder programu $($d.Name)" }
        }
    }
} catch {}

try {
    foreach ($drv in (Get-CimInstance Win32_SystemDriver -ErrorAction Stop)) {
        $dpath = [string]$drv.PathName
        $leaf = ''
        try { $leaf = ([IO.Path]::GetFileNameWithoutExtension($dpath)).ToLower() } catch {}
        $nm = ([string]$drv.Name).ToLower()
        $hit = $null
        if ($VulnDrivers.ContainsKey($nm)) { $hit = $VulnDrivers[$nm] } elseif ($leaf -and $VulnDrivers.ContainsKey($leaf)) { $hit = $VulnDrivers[$leaf] }
        if ($hit) {
            Add-Finding "Sterowniki" $hit[0] "Znany sterownik: $($drv.Name)" "$($hit[1]). Sterowniki tego typu są nadużywane do ładowania cheatów w trybie jądra." "Sterownik: $($drv.Name); Stan: $($drv.State); Start: $($drv.StartMode); Ścieżka: $dpath"
            Register-File (Resolve-DriverPath $dpath) "sterownik $($drv.Name)"
        } elseif ($dpath -and ($dpath -match $OddPathPattern -or $dpath -match $SuspiciousPattern)) {
            Add-Finding "Sterowniki" "Średni" "Sterownik w nietypowej lokalizacji: $($drv.Name)" "Sterowniki systemowe zwykle znajdują się w System32\drivers." "Sterownik: $($drv.Name); Stan: $($drv.State); Ścieżka: $dpath"
            Register-File (Resolve-DriverPath $dpath) "sterownik $($drv.Name)"
        } elseif ($drv.State -eq 'Running' -and $dpath) {
            # podpis każdego działającego sterownika (sterownik pod zmienioną nazwą / w System32\drivers też zostanie sprawdzony)
            $dp = Resolve-DriverPath $dpath
            if ($dp -match '^[A-Za-z]:\\') {
                $ds = (Get-AuthenticodeSignature -LiteralPath $dp -ErrorAction SilentlyContinue).Status
                if ($ds -and $ds -ne 'Valid') {
                    Add-Finding "Sterowniki" "Średni" "Działający sterownik bez ważnego podpisu: $($drv.Name)" "Na 64-bitowym Windows załadowany sterownik zwykle ma ważny podpis. Brak podpisu może oznaczać tryb testowy lub sterownik nadużywany przez cheaty." "Sterownik: $($drv.Name); Podpis: $ds; Ścieżka: $dp"
                    Register-File $dp "sterownik $($drv.Name) (podpis: $ds)"
                }
            }
        }
    }
} catch {
    Add-Finding "Sterowniki" "Info" "Nie udało się odczytać sterowników" "Sprawdź uprawnienia." "$($_.Exception.Message)"
}

try {
    $bcd = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)
    if ($bcd -match 'testsigning\s+Yes') { Add-Finding "Konfiguracja rozruchu" "Wysoki" "Włączony tryb testowy (testsigning)" "Pozwala ładować niepodpisane sterowniki - typowe dla cheatów w trybie jądra." "bcdedit: testsigning Yes" }
    if ($bcd -match 'nointegritychecks\s+Yes') { Add-Finding "Konfiguracja rozruchu" "Wysoki" "Wyłączone sprawdzanie integralności (nointegritychecks)" "Pozwala ładować niepodpisane sterowniki." "bcdedit: nointegritychecks Yes" }
    if ($bcd -match 'debug\s+Yes') { Add-Finding "Konfiguracja rozruchu" "Średni" "Włączony tryb debugowania jądra" "Rzadko potrzebny na komputerze gracza." "bcdedit: debug Yes" }
    if ($bcd -notmatch 'testsigning\s+Yes|nointegritychecks\s+Yes') { Add-Finding "Konfiguracja rozruchu" "Info" "Brak trybu testowego i wyłączonej integralności" "Konfiguracja rozruchu wygląda standardowo." "" }
} catch {}
try {
    $sb = Confirm-SecureBootUEFI -ErrorAction Stop
    $sev = "Info"; if (-not $sb) { $sev = "Niski" }
    Add-Finding "Konfiguracja rozruchu" $sev "Secure Boot: $sb" "Wyłączony Secure Boot ułatwia ładowanie niepodpisanych sterowników." "Confirm-SecureBootUEFI: $sb"
} catch {}

# =====================================================================
# 13. SZUKANIE PODEJRZANYCH PLIKÓW (wszyscy użytkownicy + wszystkie dyski)
# =====================================================================
Write-Step "Wyszukiwanie podejrzanych plików (profile użytkowników, wszystkie dyski)..."

$HuntRoots = New-Object System.Collections.Generic.List[object]
function Add-HuntRoot {
    param([string]$Path, [string]$Label, [int]$Depth = 5, [bool]$Sniff = $false, [bool]$Motw = $false, [bool]$Recent = $false)
    if (-not $Path) { return }
    foreach ($r in $HuntRoots) { if ($r.Path -eq $Path) { return } }
    $HuntRoots.Add([pscustomobject]@{ Path = $Path; Label = $Label; Depth = $Depth; Sniff = $Sniff; Motw = $Motw; Recent = $Recent })
}

# bieżący użytkownik (z uwzględnieniem przekierowanych folderów znanych, np. OneDrive)
$dlRedirect = $null
try { $dlRedirect = [Environment]::ExpandEnvironmentVariables([string](Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -ErrorAction Stop).'{374DE290-123F-4565-9164-39C4925E467B}') } catch {}
Add-HuntRoot (Join-Path $env:USERPROFILE 'Downloads') 'Pobrane' 6 $true $true
if ($dlRedirect) { Add-HuntRoot $dlRedirect 'Pobrane (przekierowane)' 6 $true $true }
Add-HuntRoot ([Environment]::GetFolderPath('Desktop')) 'Pulpit' 6 $true $true
Add-HuntRoot ([Environment]::GetFolderPath('MyDocuments')) 'Dokumenty' 6 $true $true
Add-HuntRoot $env:TEMP 'Temp' 6 $true $true
Add-HuntRoot $env:APPDATA 'AppData\Roaming' 3
Add-HuntRoot $env:LOCALAPPDATA 'AppData\Local' 3
# pozostałe profile użytkowników (gdy skaner uruchomiono z innego konta administratora)
foreach ($up in $UserProfiles) {
    if ($up -eq $env:USERPROFILE) { continue }
    $un = Split-Path $up -Leaf
    Add-HuntRoot "$up\Downloads" "Pobrane ($un)" 6 $true $true
    Add-HuntRoot "$up\Desktop" "Pulpit ($un)" 6 $true $true
    Add-HuntRoot "$up\Documents" "Dokumenty ($un)" 6 $true $true
    Add-HuntRoot "$up\AppData\Local\Temp" "Temp ($un)" 6 $true $true
    Add-HuntRoot "$up\AppData\Roaming" "AppData\Roaming ($un)" 3
    Add-HuntRoot "$up\AppData\Local" "AppData\Local ($un)" 3
}
Add-HuntRoot $env:ProgramData 'ProgramData' 3
Add-HuntRoot 'C:\Users\Public' 'Public' 4 $true
Add-HuntRoot (Join-Path $env:SystemRoot 'Temp') 'Windows Temp' 4 $true
Add-HuntRoot 'C:\PerfLogs' 'PerfLogs' 4 $true
Add-HuntRoot 'C:\' 'Korzeń dysku C' 3
# pozostałe dyski (D:, E:, pendrive...) - dotąd w ogóle nie były przeszukiwane
foreach ($dr in [IO.DriveInfo]::GetDrives()) {
    if ($dr.IsReady -and $dr.DriveType -in @('Fixed','Removable') -and $dr.Name.TrimEnd('\') -ne $env:SystemDrive) {
        Add-HuntRoot $dr.Name "Dysk $($dr.Name)" 3 $false $true $true
    }
}

$sniffed = 0
$motwChecked = 0
$textExt = @('.json','.cfg','.ini','.txt','.cs')
foreach ($root in $HuntRoots) {
    if (-not $root.Path -or -not (Test-Path -LiteralPath $root.Path)) { continue }
    Write-Host "    $($root.Label)..." -ForegroundColor DarkGray
    $rootErrors = @()
    $rootItems = @(Get-ChildItem -LiteralPath $root.Path -Recurse -Force -Depth $root.Depth -ErrorAction SilentlyContinue -ErrorVariable +rootErrors)
    $script:UnreadablePaths += $rootErrors.Count
    foreach ($it in $rootItems) {
        $isFile = -not $it.PSIsContainer
        $ext = ''
        if ($isFile) { $ext = $it.Extension.ToLower() }

        # Mark-of-the-Web: skąd pobrano plik - wykrywa też pliki ze zmienioną nazwą
        if ($isFile -and $root.Motw -and $motwChecked -lt 2500 -and ($ext -in ($PeExt + $ScriptExt + $ArchiveExt))) {
            $motwChecked++
            $zi = $null
            try { $zi = Get-Content -LiteralPath $it.FullName -Stream Zone.Identifier -ErrorAction Stop } catch {}
            if ($zi) {
                $ziText = ($zi | Where-Object { $_ -match 'HostUrl|ReferrerUrl' }) -join ' | '
                if ($ziText -match $BrowserPattern) {
                    Add-Finding "Pliki" "Średni" "Plik pobrany z podejrzanego adresu: $($it.Name)" "Zone.Identifier wskazuje adres źródłowy pasujący do listy wskaźników - niezależnie od obecnej nazwy pliku." "Plik: $($it.FullName); Źródło: $ziText"
                    Register-File $it.FullName "MOTW: pobrano z podejrzanego adresu ($($root.Label))"
                }
            }
        }

        if ($it.Name -match $SuspiciousPattern) {
            if ($it.PSIsContainer) {
                Add-Finding "Pliki" "Niski" "Folder o podejrzanej nazwie: $($it.Name)" "Nazwa pasuje do wzorca - sprawdź zawartość." "Ścieżka: $($it.FullName); Utworzony: $($it.CreationTime); Zmodyfikowany: $($it.LastWriteTime)"
                foreach ($ch in (Get-ChildItem -LiteralPath $it.FullName -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in $InterestExt } | Select-Object -First 20)) { Register-File $ch.FullName "plik w folderze o podejrzanej nazwie ($($it.Name))" }
            } elseif (($ext -in $InterestExt) -or ($ext -in $textExt) -or (-not $ext -and $it.Length -le 8388608)) {
                Register-File $it.FullName "nazwa pasuje do wzorca ($($root.Label))"
            }
        }
        elseif ($isFile -and $ext -in $InterestExt) {
            $recentFile = ($it.LastWriteTime -ge $Since -or $it.CreationTime -ge $Since)
            if ($it.FullName -match $OddPathPattern) {
                Register-File $it.FullName "plik w nietypowej lokalizacji ($($root.Label))"
            } elseif ($root.Recent -and $recentFile -and $it.FullName -notmatch '\\(steamapps|SteamLibrary|Epic Games|Program Files|Program Files \(x86\)|Windows)\\') {
                Register-File $it.FullName "plik w nietypowej lokalizacji ($($root.Label), zmiana w ostatnich 30 dniach)"
            }
        }
        elseif ($isFile -and $root.Sniff -and $sniffed -lt 4000 -and $it.Length -ge 4096 -and $it.Length -le 209715200) {
            # rozpoznanie po nagłówku: plik wykonywalny ukryty pod innym rozszerzeniem (.dat, .png, .txt...)
            $sniffed++
            if (Test-MzHeader $it.FullName) {
                Register-File $it.FullName "plik z nagłówkiem PE (MZ) pod rozszerzeniem '$ext' ($($root.Label))"
            }
        }
    }
}

# =====================================================================
# 14. KATALOGI GTA V / FiveM
# =====================================================================
Write-Step "Analiza katalogów GTA V i FiveM (pluginy, ASI, DLL proxy, logi)..."

$HookDlls = @('dinput8.dll','dsound.dll','d3d9.dll','d3d10.dll','d3d11.dll','d3d12.dll','dxgi.dll','version.dll','winmm.dll','xinput1_3.dll','xinput1_4.dll','xinput9_1_0.dll','winhttp.dll','wininet.dll','opengl32.dll')

foreach ($gd in $GtaDirs) {
    foreach ($f in (Get-ChildItem -LiteralPath $gd -File -Force -ErrorAction SilentlyContinue)) {
        $ext = $f.Extension.ToLower()
        # każda biblioteka o nazwie identycznej jak systemowa (System32), ale bez ważnego podpisu = proxy DLL
        $shadow = $false
        if ($ext -in @('.dll','.drv') -and $f.Name.ToLower() -notin $HookDlls -and (Test-Path -LiteralPath (Join-Path "$env:SystemRoot\System32" $f.Name))) {
            $ss = (Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue).Status
            if ($ss -ne 'Valid') { $shadow = $true }
        }
        if ($ext -eq '.asi' -or $f.Name.ToLower() -in $HookDlls -or $f.Name -match $SuspiciousPattern -or $f.Name -match 'ScriptHook|OpenIV|dinput8' -or $shadow) {
            $sev = "Niski"; if ($f.Name -match $SuspiciousPattern -or $shadow) { $sev = "Średni" }
            Add-Finding "GTA V" $sev "Plik modyfikujący grę w katalogu GTA V: $($f.Name)" "Pliki ASI / proxy DLL (np. dinput8.dll) ładują się razem z grą i służą do modów oraz cheatów. Biblioteka o nazwie systemowej bez ważnego podpisu też jest traktowana jako proxy." "Ścieżka: $($f.FullName); Zmodyfikowany: $($f.LastWriteTime)"
            Register-File $f.FullName "katalog GTA V (ASI/proxy DLL)"
        }
        elseif ($ext -in $PeExt) {
            $ss2 = (Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue).Status
            if ($ss2 -in @('NotSigned','HashMismatch')) {
                Add-Finding "GTA V" "Info" "Niepodpisany plik wykonywalny w katalogu GTA V: $($f.Name)" "Pliki dołączone do gry zwykle są podpisane. Plik trafia do analizy szczegółowej." "Ścieżka: $($f.FullName); Podpis: $ss2; Zmodyfikowany: $($f.LastWriteTime)"
                Register-File $f.FullName "katalog GTA V (niepodpisany plik wykonywalny)"
            }
        }
    }
    foreach ($sub in @('scripts','plugins','mods','x64e.rpf')) {
        $sp = Join-Path $gd $sub
        if (Test-Path -LiteralPath $sp) {
            Add-Finding "GTA V" "Niski" "Folder modów w katalogu GTA V: $sub" "Obecność folderu modyfikacji. Sprawdź, czy mody są dozwolone." "Ścieżka: $sp"
            foreach ($f in (Get-ChildItem -LiteralPath $sp -File -Recurse -Force -Depth 2 -ErrorAction SilentlyContinue | Where-Object { $_.Extension.ToLower() -in ($PeExt + @('.lua','.asi')) } | Select-Object -First 30)) { Register-File $f.FullName "folder $sub w katalogu GTA V" }
        }
    }
}

if (Test-Path -LiteralPath $FiveMApp) {
    foreach ($sd in @('plugins','mods')) {
        $plugDir = Join-Path $FiveMApp $sd
        if (Test-Path -LiteralPath $plugDir) {
            foreach ($f in (Get-ChildItem -LiteralPath $plugDir -File -Force -Recurse -ErrorAction SilentlyContinue)) {
                Add-Finding "FiveM" "Średni" "Plik w folderze $sd FiveM: $($f.Name)" "Folder $sd nie powinien zawierać nieoficjalnych bibliotek - mogą się ładować do procesu gry." "Ścieżka: $($f.FullName); Zmodyfikowany: $($f.LastWriteTime)"
                Register-File $f.FullName "folder plugins FiveM ($sd)"
            }
        }
    }
    foreach ($f in (Get-ChildItem -LiteralPath $FiveMApp -File -Force -ErrorAction SilentlyContinue)) {
        if ($f.Name.ToLower() -in $HookDlls -or $f.Extension.ToLower() -eq '.asi' -or $f.Name -match $SuspiciousPattern) {
            Add-Finding "FiveM" "Średni" "Podejrzany plik w katalogu FiveM.app: $($f.Name)" "Proxy DLL / ASI ładują się w procesie gry." "Ścieżka: $($f.FullName); Zmodyfikowany: $($f.LastWriteTime)"
            Register-File $f.FullName "katalog FiveM.app (proxy DLL/ASI)"
        }
        elseif ($f.Extension.ToLower() -in $PeExt) {
            $fs2 = (Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue).Status
            if ($fs2 -in @('NotSigned','HashMismatch')) {
                Add-Finding "FiveM" "Info" "Niepodpisany plik wykonywalny w FiveM.app: $($f.Name)" "Plik o dowolnej nazwie, bez podpisu, w katalogu klienta - trafia do analizy szczegółowej." "Ścieżka: $($f.FullName); Podpis: $fs2; Zmodyfikowany: $($f.LastWriteTime)"
                Register-File $f.FullName "katalog FiveM.app (niepodpisany plik wykonywalny)"
            }
        }
    }
    # ostatnie logi FiveM
    $logDir = Join-Path $FiveMApp 'logs'
    foreach ($lf in (Get-ChildItem -LiteralPath $logDir -Filter '*.log' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 5)) {
        $hits = @(Select-String -LiteralPath $lf.FullName -Pattern ($SuspiciousPattern + '|plugins[\\/]|\.asi|Loaded unknown|ScriptHook') -ErrorAction SilentlyContinue | Select-Object -First 10)
        foreach ($h in $hits) {
            Add-Finding "FiveM" "Średni" "Podejrzana linia w logu FiveM ($($lf.Name))" "Log klienta zawiera frazę z listy wskaźników." $h.Line.Trim()
        }
    }
} else {
    Add-Finding "FiveM" "Info" "Nie znaleziono katalogu FiveM.app" "FiveM może być zainstalowany w innej lokalizacji." "$FiveMApp"
}

# =====================================================================
# 15. HISTORIA PRZEGLĄDAREK (pobrane pliki i adresy - ślad także po usuniętym pliku)
# =====================================================================
Write-Step "Analiza historii przeglądarek (pobrane pliki, odwiedzone adresy)..."

try {
    $histFiles = New-Object System.Collections.Generic.List[object]
    foreach ($up in $UserProfiles) {
        $ld = "$up\AppData\Local"; $rd = "$up\AppData\Roaming"
        $browsers = @(
            @{ N = 'Chrome';   P = "$ld\Google\Chrome\User Data";                F = 'History' },
            @{ N = 'Edge';     P = "$ld\Microsoft\Edge\User Data";               F = 'History' },
            @{ N = 'Brave';    P = "$ld\BraveSoftware\Brave-Browser\User Data";  F = 'History' },
            @{ N = 'Vivaldi';  P = "$ld\Vivaldi\User Data";                      F = 'History' },
            @{ N = 'Opera';    P = "$rd\Opera Software\Opera Stable";            F = 'History' },
            @{ N = 'Opera GX'; P = "$rd\Opera Software\Opera GX Stable";         F = 'History' },
            @{ N = 'Firefox';  P = "$rd\Mozilla\Firefox\Profiles";               F = 'places.sqlite' }
        )
        foreach ($b in $browsers) {
            if (-not (Test-Path -LiteralPath $b.P)) { continue }
            foreach ($h in (Get-ChildItem -LiteralPath $b.P -Filter $b.F -File -Recurse -Depth 2 -Force -ErrorAction SilentlyContinue)) {
                $histFiles.Add([pscustomobject]@{ Browser = $b.N; Path = $h.FullName; User = (Split-Path $up -Leaf) })
            }
        }
    }
    $urlRx    = 'https?://[^\s"''<>\x00-\x1f]{0,150}?(?:' + $BrowserPattern + ')[^\s"''<>\x00-\x1f]{0,100}'
    $dlPathRx = '[A-Za-z]:\\[^\x00-\x1f"<>|*?]{3,240}?\.(?:exe|dll|sys|asi|msi|zip|rar|7z|iso|bat|ps1|lua)'
    foreach ($hf in $histFiles) {
        if ($null -eq (Read-FileBytes $hf.Path 16)) {
            Add-Finding "Przeglądarka" "Info" "Nie można odczytać historii $($hf.Browser) (użytkownik: $($hf.User))" "Plik jest zablokowany przez działającą przeglądarkę albo brak uprawnień. Zamknij przeglądarkę i uruchom skan ponownie." "Plik: $($hf.Path)"
            continue
        }
        $urls = @(Get-RegexMatchesInFile -Path $hf.Path -Pattern $urlRx -MaxMB 96 -MaxHits 200 | ForEach-Object { $_.Value } | Select-Object -Unique | Select-Object -First 25)
        foreach ($u in $urls) {
            Add-Finding "Przeglądarka" "Średni" "Historia $($hf.Browser): adres pasujący do listy wskaźników" "Adres z historii przeglądarki zawiera frazę z listy wskaźników (strona cheata / loader / spoofer). To wskaźnik, nie dowód użycia." "Adres: $u; Przeglądarka: $($hf.Browser); Użytkownik: $($hf.User); Plik: $($hf.Path)"
        }
        $paths = @(Get-RegexMatchesInFile -Path $hf.Path -Pattern $dlPathRx -MaxMB 96 -MaxHits 5000 | ForEach-Object { $_.Value } | Select-Object -Unique)
        $pathHits = @($paths | Where-Object { $_ -match $BrowserPattern -or $_ -match $SuspiciousPattern } | Select-Object -First 30)
        foreach ($pth in $pathHits) {
            $strong = ($pth -match $BrowserPattern)
            $exists = Test-Path -LiteralPath $pth -PathType Leaf
            $sev = "Niski"; if ($strong) { $sev = "Średni" }
            Add-Finding "Przeglądarka" $sev "Historia $($hf.Browser): pobrany plik o podejrzanej nazwie" "Przeglądarka zapisała pobranie pliku o takiej nazwie. Plik istnieje na dysku: $exists (jeśli nie - został usunięty lub przeniesiony)." "Ścieżka pobrania: $pth; Przeglądarka: $($hf.Browser); Użytkownik: $($hf.User)"
            if ($exists) { Register-File $pth "przeglądarka ($($hf.Browser)): pobrany plik" }
        }
    }
    Add-Finding "Przeglądarka" "Info" "Przeanalizowano historię przeglądarek" "Odczyt dotyczy surowych ciągów w plikach History / places.sqlite (bez parsowania SQLite); tryb prywatny i wyczyszczona historia nie zostawiają śladu." "Plików historii: $($histFiles.Count)"
} catch {
    Add-Finding "Przeglądarka" "Info" "Błąd analizy historii przeglądarek" "Sprawdź uprawnienia." "$($_.Exception.Message)"
}

# =====================================================================
# 16. KOSZ, OSTATNIE PLIKI (LNK)
# =====================================================================
Write-Step "Analiza Kosza i ostatnich plików..."

# Kosz - pliki $I zawierają oryginalną ścieżkę i czas usunięcia, a plik $R - samą zawartość (też trafia do analizy)
try {
    foreach ($drive in (Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -match '^[A-Za-z]:\\$' })) {
        $rb = $drive.Root + '$Recycle.Bin'
        foreach ($f in (Get-ChildItem -LiteralPath $rb -Force -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '$I*' })) {
            $b = Read-FileBytes $f.FullName 4096
            if (-not $b -or $b.Length -lt 30) { continue }
            $ver = [BitConverter]::ToInt64($b, 0)
            $del = $null; $orig = $null
            try { $del = [DateTime]::FromFileTime([BitConverter]::ToInt64($b, 16)) } catch {}
            if ($ver -eq 2) {
                $len = [BitConverter]::ToInt32($b, 24)
                if ($len -gt 0 -and (28 + $len * 2) -le $b.Length) { $orig = [System.Text.Encoding]::Unicode.GetString($b, 28, $len * 2).TrimEnd([char]0) }
            } else { $orig = [System.Text.Encoding]::Unicode.GetString($b, 24, [Math]::Min(520, $b.Length - 24)).Split([char]0)[0] }
            $rpath = Join-Path $f.DirectoryName ('$R' + $f.Name.Substring(2))
            if ($orig -and ($orig -match $SuspiciousPattern -or $orig -match ($CheatToolPattern -replace ' ', ''))) {
                Add-Finding "Kosz" "Średni" "W Koszu: usunięty plik o podejrzanej nazwie" "Usunięcie podejrzanego pliku tuż przed kontrolą może być próbą zatarcia śladów." "Oryginalna ścieżka: $orig; Usunięto: $del; Plik w Koszu: $rpath"
                if (Test-Path -LiteralPath $rpath -PathType Leaf) { Register-File $rpath "Kosz (usunięty plik, oryginał: $orig, usunięto $del)" }
            } elseif ($orig -and $del -and $del -ge $ScanTime.AddDays(-2) -and [IO.Path]::GetExtension($orig).ToLower() -in ($PeExt + @('.zip','.rar','.7z','.lua','.bat','.ps1'))) {
                Add-Finding "Kosz" "Niski" "W Koszu: niedawno usunięty plik wykonywalny/archiwum" "Usunięto w ciągu ostatnich 2 dni - sprawdź, co to było." "Oryginalna ścieżka: $orig; Usunięto: $del; Plik w Koszu: $rpath"
                if (Test-Path -LiteralPath $rpath -PathType Leaf) { Register-File $rpath "Kosz (niedawno usunięty, oryginał: $orig, usunięto $del)" }
            }
        }
    }
} catch {}

# Ostatnie pliki (LNK) - wszystkie profile
try {
    if (-not $script:Wsh) { $script:Wsh = New-Object -ComObject WScript.Shell }
    foreach ($up in $UserProfiles) {
        foreach ($lnk in (Get-ChildItem -LiteralPath "$up\AppData\Roaming\Microsoft\Windows\Recent" -Filter '*.lnk' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since })) {
            $target = $null
            try { $target = $script:Wsh.CreateShortcut($lnk.FullName).TargetPath } catch {}
            if ($lnk.Name -match $SuspiciousPattern -or $target -match $SuspiciousPattern) {
                Add-Finding "Ostatnie pliki" "Średni" "Ostatnio otwierany plik o podejrzanej nazwie" "Skrót w 'Ostatnie' wskazuje, że użytkownik otwierał ten plik/folder." "Skrót: $($lnk.Name); Cel: $target; Czas: $($lnk.LastWriteTime); Profil: $up"
                if ($target) { Register-File $target "ostatnio otwierany plik (LNK)" }
            }
        }
    }
} catch {}

# =====================================================================
# 17. GŁĘBOKA ANALIZA PODEJRZANYCH PLIKÓW
# =====================================================================
Write-Step ("Głęboka analiza plików (kolejka: {0})..." -f $FileQueue.Count)

function Invoke-DeepFileAnalysis {
    param([string]$Path, [string[]]$Reasons)

    $score = 0
    $flags = New-Object System.Collections.Generic.List[string]
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("Ścieżka: $Path")
    $lines.Add("Powody wytypowania: " + ($Reasons -join ' | '))

    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item -or $item.PSIsContainer) {
        $script:UnreadablePaths++
        $lines.Add("Plik nie istnieje lub jest katalogiem (mógł zostać usunięty / przeniesiony po uruchomieniu).")
        $sev = "Info"; if (($Reasons -join ' ') -match 'wzorca|UserAssist|BAM|Prefetch|MUICache|Compatibility') { $sev = "Średni" }
        Add-Finding "Analiza plików" $sev "Plik zarejestrowany w artefaktach, ale nie istnieje: $([IO.Path]::GetFileName($Path))" "Plik był używany, ale go już nie ma - zwróć uwagę na czas usunięcia (USN, Kosz)." ($lines -join "`n")
        $FileReports.Add((New-FileReport -Path $Path -Score 0 -Severity $sev -Flags @('plik nie istnieje') -Lines $lines.ToArray() -Reasons $Reasons))
        return
    }

    $name = $item.Name
    $ext  = $item.Extension.ToLower()
    $lines.Add("Rozmiar: $($item.Length) B; Utworzony: $($item.CreationTime); Zmodyfikowany: $($item.LastWriteTime); Ostatni dostęp: $($item.LastAccessTime)")

    # nazwa / lokalizacja
    if ($name -match $SuspiciousPattern) { $score += 2; $flags.Add("nazwa pasuje do wzorca") }
    if ($Path -match $OddPathPattern)    { $score += 1; $flags.Add("nietypowa lokalizacja") }
    if ($Reasons.Count -ge 2)            { $score += 1; $flags.Add("występuje w $($Reasons.Count) artefaktach") }
    $disguised = (($Reasons -join ' ') -match 'nagłówkiem PE')
    if ($disguised) { $score += 2; $flags.Add("plik wykonywalny (nagłówek MZ) pod rozszerzeniem '$ext'") }

    # hash
    $hash = $null
    try { $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
    $lines.Add("SHA256: $hash")
    if ($hash -and $KnownBadHashes.ContainsKey($hash)) { $score += 6; $flags.Add("hash z własnej bazy znanych cheatów: $($KnownBadHashes[$hash])") }

    # podpis i informacje o wersji
    $isPE = (($ext -in $PeExt) -or $disguised)
    if ($isPE) {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction SilentlyContinue
        $signer = ''
        if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
        $lines.Add("Podpis cyfrowy: $($sig.Status); Podpisujący: $signer")
        if ($sig.Status -eq 'HashMismatch') { $score += 2; $flags.Add("podpis nieprawidłowy (plik zmodyfikowany po podpisaniu)") }
        elseif ($sig.Status -in @('NotSigned','UnknownError','NotTrusted')) { $score += 1; $flags.Add("brak ważnego podpisu ($($sig.Status))") }

        $vi = $item.VersionInfo
        $lines.Add("Wersja: Firma='$($vi.CompanyName)'; Produkt='$($vi.ProductName)'; Opis='$($vi.FileDescription)'; OriginalFilename='$($vi.OriginalFilename)'; Wersja pliku='$($vi.FileVersion)'")
        if ($vi.OriginalFilename -and $vi.OriginalFilename -ne $name -and $vi.OriginalFilename -notmatch '^\s*$') {
            $score += 1; $flags.Add("nazwa pliku różni się od oryginalnej ($($vi.OriginalFilename))")
        }
        if ($sig.Status -ne 'Valid' -and -not $vi.CompanyName) { $score += 1; $flags.Add("brak podpisu i brak informacji o producencie") }

        # nagłówek PE
        $head = Read-FileBytes $Path 65536
        if ($head -and $head.Length -gt 0x80 -and $head[0] -eq 0x4D -and $head[1] -eq 0x5A) {
            $pe = [BitConverter]::ToInt32($head, 0x3C)
            if ($pe -gt 0 -and ($pe + 24) -lt $head.Length -and $head[$pe] -eq 0x50 -and $head[$pe + 1] -eq 0x45) {
                $nsec = [BitConverter]::ToUInt16($head, $pe + 6)
                $ts   = [BitConverter]::ToUInt32($head, $pe + 8)
                $opt  = [BitConverter]::ToUInt16($head, $pe + 20)
                $compile = $null
                try { $compile = [DateTimeOffset]::FromUnixTimeSeconds([int64]$ts).UtcDateTime } catch {}
                $secNames = @()
                $off = $pe + 24 + $opt
                for ($i = 0; $i -lt $nsec -and ($off + 40) -le $head.Length; $i++) {
                    $secNames += ([System.Text.Encoding]::ASCII.GetString($head, $off, 8)).TrimEnd([char]0)
                    $off += 40
                }
                $lines.Add("Nagłówek PE: kompilacja (UTC) $compile; sekcje: $($secNames -join ', ')")
                $packed = @($secNames | Where-Object { $_ -match '^\.?(upx\d|vmp\d|themida|enigma\d|aspack|mpress|petite|oreans|winlice)' })
                if ($packed.Count -gt 0) { $score += 2; $flags.Add("sekcje packera/protektora: $($packed -join ', ')") }
            } else { $lines.Add("Nagłówek PE: uszkodzony lub nietypowy.") ; $score += 1; $flags.Add("uszkodzony nagłówek PE") }
        } elseif ($head) {
            $score += 2; $flags.Add("rozszerzenie $ext, ale brak nagłówka PE (podszywanie się pod bibliotekę/program)")
            $lines.Add("Plik nie ma nagłówka PE (MZ) mimo rozszerzenia $ext.")
        }

        # entropia (próbka 512 KB ze środka pliku)
        $ent = Get-FileEntropy $Path
        $lines.Add("Entropia (próbka 512 KB): $ent")
        if ($ent -ge 7.2) { $score += 1; $flags.Add("wysoka entropia $ent (spakowany/zaszyfrowany kod)") }
    }

    # MOTW - skąd pobrano plik
    try {
        $zi = Get-Content -LiteralPath $Path -Stream Zone.Identifier -ErrorAction Stop
        $ziText = ($zi | Where-Object { $_ -match 'ZoneId|HostUrl|ReferrerUrl' }) -join ' | '
        $lines.Add("Mark-of-the-Web: $ziText")
        if ($ziText -match $BrowserPattern) { $score += 2; $flags.Add("pobrano z podejrzanego adresu") }
    } catch {
        if ($Path -match '\\Downloads\\') { $lines.Add("Mark-of-the-Web: brak (plik w Pobranych bez znacznika - mógł zostać odblokowany lub wypakowany)") }
    }
    # alternatywne strumienie danych
    try {
        $ads = @(Get-Item -LiteralPath $Path -Stream * -ErrorAction Stop | Where-Object { $_.Stream -notin @(':$DATA','Zone.Identifier') })
        if ($ads.Count -gt 0) { $score += 1; $flags.Add("alternatywne strumienie NTFS: $($ads.Stream -join ', ')"); $lines.Add("ADS: $($ads.Stream -join ', ')") }
    } catch {}

    # ciągi znaków w pliku - CAŁY plik (do $MaxScanMB), ciągi ANSI oraz UTF-16 (z parzystego i nieparzystego przesunięcia)
    if ($isPE -or $ext -in ($ScriptExt + @('.json','.cfg','.ini','.txt','.cs'))) {
        $hits = @(Get-RegexMatchesInFile -Path $Path -Pattern $AllStrings -MaxMB $MaxScanMB -Utf16 $true)
        if ($item.Length -gt ([int64]$MaxScanMB * 1048576)) { $lines.Add("UWAGA: plik większy niż $MaxScanMB MB - przeszukano tylko jego początek (zwiększ `$MaxScanMB)."); $flags.Add("plik większy niż $MaxScanMB MB - przeszukany częściowo") }
        $cheat = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
        $game  = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
        $api   = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($h in $hits) {
            if ($h.Kind -eq 'c') { [void]$cheat.Add($h.Value) }
            elseif ($h.Kind -eq 'g') { [void]$game.Add($h.Value) }
            elseif ($h.Kind -eq 'a') { [void]$api.Add($h.Value) }
        }
        if ($cheat.Count -gt 0) {
            $score += 2; if ($cheat.Count -ge 3) { $score += 1 }
            $flags.Add("ciągi charakterystyczne dla cheatów: $($cheat -join ', ')")
        }
        if ($game.Count -gt 0) { $score += 1; $flags.Add("odwołania do procesu gry: $($game -join ', ')") }
        if ($api.Count -ge 5) { $score += 2; $flags.Add("API wstrzykiwania/pamięci ($($api.Count)): $($api -join ', ')") }
        elseif ($api.Count -ge 3) { $score += 1; $flags.Add("API wstrzykiwania/pamięci ($($api.Count)): $($api -join ', ')") }
        if ($game.Count -gt 0 -and $api.Count -ge 3) { $score += 1; $flags.Add("połączenie: odwołania do gry + API wstrzykiwania") }
        $lines.Add("Ciągi cheatowe: $($cheat -join ', ') | Ciągi gry: $($game -join ', ') | API: $($api -join ', ')")
    }

    # archiwa ZIP / JAR: lista nazw wpisów (nazwy plików w środku nie są widoczne jako ciągi w skompresowanych danych)
    if ($ext -in @('.zip','.jar')) {
        try {
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
            $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
            try {
                $names = @($zip.Entries | ForEach-Object { $_.FullName })
                $lines.Add("Archiwum: $($names.Count) wpisów")
                $badNames = @($names | Where-Object { $_ -match $SuspiciousPattern -or $_ -match ($CheatToolPattern -replace ' ', '') })
                $peNames = @($names | Where-Object { $x = ''; try { $x = [IO.Path]::GetExtension($_).ToLower() } catch {}; $x -in $PeExt })
                if ($badNames.Count -gt 0) { $score += 2; $flags.Add("archiwum zawiera pliki o podejrzanych nazwach: " + (($badNames | Select-Object -First 8) -join ', ')) }
                if ($peNames.Count -gt 0) { $lines.Add("Pliki wykonywalne w archiwum: " + (($peNames | Select-Object -First 15) -join ', ')) }
            } finally { $zip.Dispose() }
        } catch { $lines.Add("Archiwum: nie udało się odczytać listy wpisów ($($_.Exception.Message))") }
    } elseif ($ext -in @('.rar','.7z','.iso','.vhd','.vhdx','.vmdk','.img','.cab','.gz','.tar')) {
        $lines.Add("Archiwum / obraz dysku: skaner nie otwiera tego formatu - zawartość wymaga ręcznego sprawdzenia (rozpakowanie lub zamontowanie).")
        $flags.Add("zawartość archiwum/obrazu niesprawdzona")
    }

    $sev = "Info"
    if ($score -ge 6) { $sev = "Wysoki" } elseif ($score -ge 3) { $sev = "Średni" } elseif ($score -ge 1) { $sev = "Niski" }
    $lines.Add("OCENA RYZYKA: $score pkt => $sev")

    $FileReports.Add((New-FileReport -Path $Path -Score $score -Severity $sev -Flags $flags.ToArray() -Lines $lines.ToArray() -Reasons $Reasons))
    $flagText = if ($flags.Count) { $flags -join '; ' } else { 'brak istotnych wskaźników' }
    Add-Finding "Analiza plików" $sev "Plik: $name (ocena $score)" "Wskaźniki: $flagText" ($lines -join "`n")
}

# wstępna selekcja: plik PE z WAŻNYM podpisem, wytypowany wyłącznie z powodu lokalizacji, nie zajmuje miejsca w głębokiej analizie
$ranked = New-Object System.Collections.Generic.List[object]
$trustedSkipped = New-Object System.Collections.Generic.List[string]
$pre = 0
foreach ($e in @($FileQueue.Values)) {
    $prio = Get-QueuePriority $e
    $weakOnly = (@($e.Reasons | Where-Object { $_ -notmatch '^plik w nietypowej lokalizacji' }).Count -eq 0)
    $x = ''
    try { $x = [IO.Path]::GetExtension($e.Path).ToLower() } catch {}
    if ($weakOnly -and $x -in $PeExt -and $pre -lt 3000 -and (Test-Path -LiteralPath $e.Path -PathType Leaf)) {
        $pre++
        $st = (Get-AuthenticodeSignature -LiteralPath $e.Path -ErrorAction SilentlyContinue).Status
        $isBad = $false
        if ($KnownBadHashes.Count -gt 0) { try { $isBad = $KnownBadHashes.ContainsKey((Get-FileHash -LiteralPath $e.Path -Algorithm SHA256 -ErrorAction Stop).Hash) } catch {} }
        if ($st -eq 'Valid' -and -not $isBad) { $trustedSkipped.Add($e.Path); continue }
        elseif ($st -or $isBad) { $prio += 30 }
        if ($isBad) { $prio += 200 }
    }
    $ranked.Add([pscustomobject]@{ Path = $e.Path; Reasons = $e.Reasons; Priority = $prio })
}
$sortedQ = @($ranked | Sort-Object @{ Expression = { $_.Priority }; Descending = $true }, @{ Expression = { $_.Reasons.Count }; Descending = $true })
$queue = @($sortedQ | Select-Object -First $MaxDeepFiles)
$overflow = @($sortedQ | Select-Object -Skip $MaxDeepFiles)

if ($trustedSkipped.Count -gt 0) {
    Add-Finding "Analiza plików" "Info" "Pominięto $($trustedSkipped.Count) plików z ważnym podpisem cyfrowym" "Pliki wytypowane wyłącznie z powodu lokalizacji, z ważnym podpisem, nie zajmują miejsca w głębokiej analizie. Ważny podpis nie gwarantuje bezpieczeństwa (kradzione certyfikaty, podpisane podatne sterowniki)." (($trustedSkipped | Select-Object -First 100) -join "`n")
}
if ($overflow.Count -gt 0) {
    Add-Finding "Analiza plików" "Info" "Kolejka plików przekroczyła limit" "Szczegółowo przeanalizowano $MaxDeepFiles plików (priorytet: siła sygnałów - Defender/sterowniki/moduły/procesy). Pozostałe są w raporcie w zakładce Pliki jako 'poza limitem'. Zwiększ `$MaxDeepFiles, aby objąć resztę." "W kolejce: $($FileQueue.Count); poza limitem: $($overflow.Count)"
    foreach ($o in ($overflow | Select-Object -First 400)) {
        $FileReports.Add((New-FileReport -Path $o.Path -Score 0 -Severity 'Info' -Flags @('poza limitem głębokiej analizy') -Lines @("Ścieżka: $($o.Path)", ("Powody wytypowania: " + ($o.Reasons -join ' | ')), "Plik NIE został przeanalizowany (limit $MaxDeepFiles plików). Zwiększ `$MaxDeepFiles lub zawęź skan.") -Reasons $o.Reasons.ToArray()))
    }
}
$n = 0
foreach ($q in $queue) {
    $n++
    Write-Host ("    [{0}/{1}] {2}" -f $n, $queue.Count, $q.Path) -ForegroundColor DarkGray
    try { Invoke-DeepFileAnalysis -Path $q.Path -Reasons $q.Reasons.ToArray() }
    catch { Add-Finding "Analiza plików" "Info" "Błąd analizy pliku" "Nie udało się w pełni przeanalizować pliku." "Plik: $($q.Path); Błąd: $($_.Exception.Message)" }
}

# =====================================================================
# 18. KONTROLE DODATKOWE: SYSTEM, PODPISY, STRUMIENIE I PLIKI UKRYTE
# =====================================================================
Write-Step "Dodatkowe kontrole systemu, podpisów i plików..."

# Informacje o komputerze / hypervisorze
try {
    $computer = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop |
        Select-Object Manufacturer, Model, HypervisorPresent
    if ($computer) {
        Add-Finding "Informacje o systemie" "Info" "Producent, model i hypervisor" `
            "Dane sprzętowe/środowiska wirtualnego. HypervisorPresent=True może być normalne (np. Hyper-V, VBS, WSL lub maszyna wirtualna)." `
            "Producent: $($computer.Manufacturer); Model: $($computer.Model); HypervisorPresent: $($computer.HypervisorPresent)"
    }
} catch {
    Add-Finding "Informacje o systemie" "Info" "Nie udało się odczytać informacji o komputerze" `
        "Polecenie Win32_ComputerSystem nie zwróciło danych." "$($_.Exception.Message)"
}

# Jawny odczyt podpisu dla plików z kolejki
foreach ($entry in $queue) {
    if (-not (Test-Path -LiteralPath $entry.Path -PathType Leaf)) { continue }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $entry.Path -ErrorAction Stop
        $signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "brak danych o podpisującym" }
        $sev = "Info"
        if ($sig.Status -in @("HashMismatch", "NotTrusted", "UnknownError")) { $sev = "Średni" }
        elseif ($sig.Status -eq "NotSigned") { $sev = "Niski" }
        Add-Finding "Podpisy plików" $sev "Status podpisu: $($sig.Status)" `
            "Brak podpisu sam w sobie nie oznacza złośliwości. Porównaj wydawcę, hash i pochodzenie pliku." `
            "Plik: $($entry.Path); Status: $($sig.Status); Podpisujący: $signer"
    } catch {
        Add-Finding "Podpisy plików" "Info" "Nie udało się sprawdzić podpisu pliku" `
            "Plik mógł być niedostępny lub nieobsługiwany." "Plik: $($entry.Path); Błąd: $($_.Exception.Message)"
    }
}

# Alternatywne strumienie NTFS dla plików w kolejce
foreach ($entry in $queue) {
    if (-not (Test-Path -LiteralPath $entry.Path -PathType Leaf)) { continue }
    try {
        $streams = @(Get-Item -LiteralPath $entry.Path -Stream * -ErrorAction Stop |
            Where-Object { $_.Stream -notin @(':$DATA', '::$DATA') })
        if ($streams.Count -gt 0) {
            $names = ($streams | ForEach-Object { "$($_.Stream) ($($_.Length) B)" }) -join ", "
            Add-Finding "Strumienie NTFS" "Niski" "Dodatkowe strumienie danych pliku" `
                "ADS mogą być legalne (np. Zone.Identifier), ale warto sprawdzić ich nazwy i zawartość." `
                "Plik: $($entry.Path); Strumienie: $names"
        }
    } catch {}
}

# Widoczne także ukryte/systemowe elementy w katalogach gry
$inspectDirs = @($GtaDirs) + @($FiveMApp)
foreach ($dir in ($inspectDirs | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) } | Select-Object -Unique)) {
    try {
        $hiddenItems = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop |
            Where-Object { ($_.Attributes -band [IO.FileAttributes]::Hidden) -or ($_.Attributes -band [IO.FileAttributes]::System) })
        foreach ($hidden in ($hiddenItems | Select-Object -First 100)) {
            $sev = "Info"
            if ($hidden.Name -match $SuspiciousPattern -or $hidden.Extension -in @(".asi", ".dll", ".exe")) { $sev = "Niski" }
            Add-Finding "Pliki ukryte" $sev "Ukryty/systemowy element w katalogu gry" `
                "Element znaleziono przy użyciu enumeracji z -Force. Atrybut ukryty/systemowy nie jest dowodem nadużycia." `
                "Ścieżka: $($hidden.FullName); Atrybuty: $($hidden.Attributes); Zmodyfikowany: $($hidden.LastWriteTime)"
        }
    } catch {}
}

# =====================================================================
# 19. PODSUMOWANIE I RAPORT HTML
# =====================================================================
if ($script:UnreadablePaths -gt 0) {
    Add-Finding "Kompletność skanowania" "Info" "Nie udało się odczytać części ścieżek" "Licznik obejmuje błędy enumeracji katalogów oraz pliki, które zniknęły lub stały się niedostępne podczas skanowania. Wynik może być niepełny." "Liczba błędów/niedostępnych ścieżek: $($script:UnreadablePaths)"
}
Write-Step "Tworzenie raportu..."

$SevOrder = @{ 'Wysoki' = 0; 'Średni' = 1; 'Niski' = 2; 'Info' = 3 }
$sorted = @($Findings | Sort-Object @{ Expression = { $SevOrder[$_.Severity] } }, Category)

$reportPath = Join-Path $ReportDir ("AntiCheat-Report-{0}.html" -f (Get-Date -Format "yyyyMMdd-HHmmss"))

$counts = [ordered]@{
    Wysoki = @($Findings | Where-Object Severity -eq "Wysoki").Count
    Średni = @($Findings | Where-Object Severity -eq "Średni").Count
    Niski  = @($Findings | Where-Object Severity -eq "Niski").Count
    Info   = @($Findings | Where-Object Severity -eq "Info").Count
}

function Enc([string]$s) { return [System.Net.WebUtility]::HtmlEncode($s) }
function Get-SevClass([string]$s) {
    switch ($s) { 'Wysoki' { return 'high' } 'Średni' { return 'med' } 'Niski' { return 'low' } default { return 'info' } }
}

# metody wykrycia każdego pliku (skąd został wyciągnięty) + liczniki
$methodCount = @{}
foreach ($fr in $FileReports) {
    $ms = @($fr.Reasons | ForEach-Object { (Resolve-Method $_).Method } | Select-Object -Unique)
    $fr | Add-Member -NotePropertyName Methods -NotePropertyValue $ms -Force
    foreach ($mn in $ms) { $methodCount[$mn] = 1 + [int]$methodCount[$mn] }
}
$fileSev = @{ Wysoki = 0; Średni = 0; Niski = 0; Info = 0 }
foreach ($fr in $FileReports) { $fileSev[$fr.Severity] = 1 + [int]$fileSev[$fr.Severity] }

# --- tabela wszystkich wyników ---
$rows = foreach ($f in $sorted) {
    $cls = Get-SevClass $f.Severity
    "<tr class='$cls' data-category='$(Enc $f.Category)' data-severity='$(Enc $f.Severity)'><td><span class='tag m'>$(Enc $f.Category)</span></td><td><span class='badge $cls'>$(Enc $f.Severity)</span></td><td>$(Enc $f.Title)</td><td>$(Enc $f.Details)</td><td><pre>$(Enc $f.Evidence)</pre></td></tr>"
}
if (-not $rows) {
    $rows = "<tr><td colspan='5'>Nie znaleziono pasujących wpisów. To nie gwarantuje, że komputer jest wolny od cheatów.</td></tr>"
}

# --- karty plików: rodzaj pliku + skąd i jaką metodą wyciągnięto ---
$fileCards = foreach ($fr in ($FileReports | Sort-Object @{ Expression = { $_.Score }; Descending = $true }, Path)) {
    $cls = Get-SevClass $fr.Severity
    $srcRows = ($fr.Reasons | ForEach-Object {
        $mm = Resolve-Method $_
        "<tr><td><span class='tag m'>$(Enc $mm.Method)</span></td><td>$(Enc $mm.Where)</td><td>$(Enc $_)</td></tr>"
    }) -join ''
    $chips = ($fr.Methods | ForEach-Object { "<span class='tag m'>$(Enc $_)</span>" }) -join ''
    $fl = ($fr.Flags | ForEach-Object { "<li>" + (Enc $_) + "</li>" }) -join ''
    if (-not $fl) { $fl = "<li>brak istotnych wskaźników</li>" }
    $extLabel = $fr.Ext; if (-not $extLabel) { $extLabel = '(brak)' }
    $goneTag = ''; if ($fr.Flags -contains 'plik nie istnieje') { $goneTag = "<span class='tag gone'>brak na dysku</span>" }
    $open = ''; if ($fr.Severity -eq 'Wysoki') { $open = ' open' }
    $body = Enc ($fr.Lines -join "`n")
    "<details class='file $cls'$open data-severity='$(Enc $fr.Severity)' data-type='$(Enc $fr.Type)' data-methods='$(Enc ($fr.Methods -join '|'))'><summary><span class='badge $cls'>$(Enc $fr.Severity)</span><span class='tag t'>$(Enc $extLabel)</span>$goneTag<span class='pts'>$($fr.Score) pkt</span><span class='path'>$(Enc $fr.Path)</span><span class='chips'>$chips</span></summary><div class='body'><h4>Skąd i jaką metodą znaleziono ten plik</h4><table class='src'><thead><tr><th>Metoda</th><th>Gdzie to sprawdzić ręcznie</th><th>Szczegół (dlaczego wytypowano)</th></tr></thead><tbody>$srcRows</tbody></table><h4>Wskaźniki</h4><ul>$fl</ul><h4>Analiza szczegółowa</h4><pre>$body</pre></div></details>"
}
if (-not $fileCards) { $fileCards = "<p class='empty'>Brak plików w kolejce do analizy.</p>" }

# --- opcje filtrów ---
$typeOptions = ($FileReports | Group-Object Type | Sort-Object Name | ForEach-Object { "<option value='$(Enc $_.Name)'>$(Enc $_.Name) ($($_.Count))</option>" }) -join "`n"
$methodNames = New-Object System.Collections.Generic.List[string]
foreach ($mn in $methodCount.Keys) { $methodNames.Add([string]$mn) }
foreach ($f in $Findings) { $methodNames.Add([string]$f.Category) }
$methodOptions = ($methodNames | Sort-Object -Unique | ForEach-Object { "<option value='$(Enc $_)'>$(Enc $_)</option>" }) -join "`n"

# --- legenda metod ---
$legendRows = foreach ($mm in $MethodMap) {
    "<tr><td><span class='tag m'>$(Enc $mm.Method)</span></td><td>$(Enc $mm.Where)</td><td>$([int]$methodCount[$mm.Method])</td></tr>"
}

$css = @'
:root{color-scheme:dark;--bg:#000;--panel:#0d0d0d;--panel2:#151515;--line:#262626;--txt:#e8e8e8;--mut:#8b8b8b;--hi:#ff4d5e;--med:#ffa733;--lo:#5aa9ff;--inf:#7d7d7d;--acc:#3ddc97}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;padding:28px;background:#000;color:var(--txt);font:14px/1.5 'Segoe UI',Arial,sans-serif}
h1{margin:0 0 4px;font-size:26px;color:#fff}
h4{margin:16px 0 6px;color:#fff;font-size:13px;text-transform:uppercase;letter-spacing:.05em}
.meta{color:var(--mut);margin:0 0 16px}
.note{background:#1a1500;border-left:4px solid var(--med);padding:12px 14px;border-radius:4px;color:#f2deb0}
.cards{display:flex;flex-wrap:wrap;gap:12px;margin:18px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 18px;min-width:118px}
.card b{display:block;color:var(--mut);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.05em}
.card span{font-size:26px;font-weight:700}
.card small{display:block;color:var(--mut);font-size:11px}
.card[data-sev]{cursor:pointer}
.card[data-sev]:hover{border-color:#5a5a5a}
.card.high span{color:var(--hi)}.card.med span{color:var(--med)}.card.low span{color:var(--lo)}.card.info span{color:var(--inf)}
.filters{position:sticky;top:0;z-index:5;display:flex;flex-wrap:wrap;gap:12px;align-items:flex-end;background:rgba(10,10,10,.94);padding:12px;border:1px solid var(--line);border-radius:8px;margin:14px 0}
.filters label{display:flex;flex-direction:column;gap:4px;font-size:12px;font-weight:600;color:var(--mut)}
.filters label.grow{flex:1;min-width:220px}
.filters select,.filters input{padding:8px;background:#000;color:var(--txt);border:1px solid #333;border-radius:6px;min-width:190px;font:inherit}
.filters input{width:100%}
button{padding:8px 14px;border:1px solid #333;border-radius:6px;background:#161616;color:var(--txt);cursor:pointer;font:inherit}
button:hover{border-color:#666;background:#1d1d1d}
.tabs{display:flex;gap:8px;margin:18px 0 10px;border-bottom:1px solid var(--line)}
.tabs button{border:0;border-bottom:3px solid transparent;border-radius:0;background:none;padding:10px 14px;color:var(--mut)}
.tabs button.on{color:#fff;border-bottom-color:var(--acc)}
.panel{display:none}
body[data-tab=files] #tab-files,body[data-tab=results] #tab-results,body[data-tab=legend] #tab-legend{display:block}
body[data-tab=results] .only-files,body[data-tab=legend] .only-files{display:none}
body[data-tab=legend] .filters{display:none}
.toolbar{display:flex;gap:8px;margin:0 0 10px}
details.file{background:var(--panel);border:1px solid var(--line);border-left:5px solid #555;border-radius:6px;margin:8px 0;padding:0}
details.file.high{border-left-color:var(--hi)}details.file.med{border-left-color:var(--med)}details.file.low{border-left-color:var(--lo)}details.file.info{border-left-color:#444}
details.file>summary{cursor:pointer;padding:10px 14px;display:flex;flex-wrap:wrap;gap:8px;align-items:center;list-style:none}
details.file>summary::-webkit-details-marker{display:none}
details.file>summary:hover{background:#131313}
.path{flex:1 1 320px;word-break:break-all;color:#fff}
.pts{color:var(--mut);font-size:12px}
.chips{display:flex;gap:4px;flex-wrap:wrap}
.body{padding:2px 16px 14px;border-top:1px solid var(--line)}
.badge{display:inline-block;min-width:62px;text-align:center;padding:1px 9px;border-radius:5px;font-size:12px;font-weight:700;border:1px solid #333}
.badge.high{background:#3a0b12;color:#ff8d99;border-color:#7a1f2b}
.badge.med{background:#3a2606;color:#ffc470;border-color:#7a5212}
.badge.low{background:#0c2036;color:#8cc3ff;border-color:#1f4a78}
.badge.info{background:#1a1a1a;color:#aaa;border-color:#333}
.tag{display:inline-block;padding:1px 9px;border-radius:10px;font-size:12px;border:1px solid #333;background:#161616;color:#ddd}
.tag.m{border-color:#245c44;color:#7be3b5;background:#09160f}
.tag.t{border-color:#34508a;color:#9bbcf5;background:#0b1020;font-family:Consolas,monospace}
.tag.gone{border-color:#7a3333;color:#f5a0a0;background:#1a0b0b}
table{width:100%;border-collapse:collapse;background:var(--panel);font-size:13px}
th,td{padding:9px 10px;border:1px solid #222;text-align:left;vertical-align:top}
th{background:#171717;color:#ddd}
table.src{margin-top:4px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:0;padding:10px;background:#050505;border:1px solid #1d1d1d;border-radius:6px;font:12px/1.45 Consolas,'Courier New',monospace;color:#cfcfcf}
td pre{padding:0;border:0;background:none}
ul{margin:4px 0 4px 20px;padding:0}
tr.high td:nth-child(3){color:#ff9aa5}
.empty{color:var(--mut);padding:18px;text-align:center}
.foot{color:var(--mut);font-size:12px;margin-top:28px}
a{color:var(--acc)}
'@

$js = @'
(function(){
var body=document.body;
function g(id){return document.getElementById(id);}
var sev=g('sev'),typ=g('type'),met=g('met'),q=g('q');
function txt(el){if(el._t===undefined){el._t=el.textContent.toLowerCase();}return el._t;}
function apply(){
 var s=sev.value,t=typ.value,m=met.value,x=q.value.toLowerCase();
 var nf=0,nr=0,i;
 var files=document.querySelectorAll('details.file');
 for(i=0;i<files.length;i++){
  var el=files[i];
  var ok=(!s||el.getAttribute('data-severity')===s)&&(!t||el.getAttribute('data-type')===t)&&(!m||(el.getAttribute('data-methods')||'').split('|').indexOf(m)>=0)&&(!x||txt(el).indexOf(x)>=0);
  el.hidden=!ok;if(ok){nf++;}
 }
 var rows=document.querySelectorAll('#results tbody tr');
 for(i=0;i<rows.length;i++){
  var r=rows[i];
  var ok2=(!s||r.getAttribute('data-severity')===s)&&(!m||r.getAttribute('data-category')===m)&&(!x||txt(r).indexOf(x)>=0);
  r.hidden=!ok2;if(ok2){nr++;}
 }
 g('cntF').textContent=nf;g('cntR').textContent=nr;
 g('emptyF').hidden=(nf>0||files.length===0);
 g('emptyR').hidden=(nr>0||rows.length===0);
}
function setTab(name){
 body.setAttribute('data-tab',name);
 var bs=document.querySelectorAll('.tabs button');
 for(var i=0;i<bs.length;i++){bs[i].className=(bs[i].getAttribute('data-tab')===name)?'on':'';}
}
var tb=document.querySelectorAll('.tabs button');
for(var i=0;i<tb.length;i++){tb[i].addEventListener('click',function(){setTab(this.getAttribute('data-tab'));});}
var cards=document.querySelectorAll('.card[data-sev]');
for(var j=0;j<cards.length;j++){cards[j].addEventListener('click',function(){sev.value=this.getAttribute('data-sev');apply();});}
g('reset').addEventListener('click',function(){sev.value='';typ.value='';met.value='';q.value='';apply();});
g('expand').addEventListener('click',function(){var d=document.querySelectorAll('details.file');for(var k=0;k<d.length;k++){if(!d[k].hidden){d[k].open=true;}}});
g('collapse').addEventListener('click',function(){var d=document.querySelectorAll('details.file');for(var k=0;k<d.length;k++){d[k].open=false;}});
sev.addEventListener('change',apply);typ.addEventListener('change',apply);met.addEventListener('change',apply);q.addEventListener('input',apply);
apply();
})();
'@

$fileTotal = $FileReports.Count
$rowTotal  = @($sorted).Count

$html = @"
<!doctype html>
<html lang="pl"><head><meta charset="utf-8"><meta name="color-scheme" content="dark"><title>VV scaner PC - raport</title>
<style>
$css
</style></head><body data-tab="files">
<h1>VV scaner PC</h1>
<p class="meta">Data skanowania: $($ScanTime.ToString("yyyy-MM-dd HH:mm:ss")) &middot; Komputer: $(Enc $env:COMPUTERNAME) &middot; Administrator: $IsAdmin &middot; Profile użytkowników: $($UserProfiles.Count)</p>
<div class="note"><b>Ważne:</b> raport wskazuje elementy do ręcznej weryfikacji. Nie potwierdza używania cheatów. Legalne programy mogą wyglądać podobnie, a zaawansowane narzędzia mogą nie zostać wykryte.</div>

<div class="cards">
<div class="card high" data-sev="Wysoki" title="Kliknij, aby filtrować"><b>Wysokie</b><span>$($counts.Wysoki)</span><small>pliki: $($fileSev['Wysoki'])</small></div>
<div class="card med" data-sev="Średni" title="Kliknij, aby filtrować"><b>Średnie</b><span>$($counts.Średni)</span><small>pliki: $($fileSev['Średni'])</small></div>
<div class="card low" data-sev="Niski" title="Kliknij, aby filtrować"><b>Niskie</b><span>$($counts.Niski)</span><small>pliki: $($fileSev['Niski'])</small></div>
<div class="card info" data-sev="Info" title="Kliknij, aby filtrować"><b>Informacyjne</b><span>$($counts.Info)</span><small>pliki: $($fileSev['Info'])</small></div>
<div class="card"><b>Pliki w raporcie</b><span>$fileTotal</span><small>przeanalizowane: $($queue.Count)</small></div>
<div class="card"><b>Nieodczytane ścieżki</b><span>$($script:UnreadablePaths)</span></div>
</div>

<div class="filters">
<label>Poziom zagrożenia<select id="sev"><option value="">Wszystkie poziomy</option><option>Wysoki</option><option>Średni</option><option>Niski</option><option>Info</option></select></label>
<label class="only-files">Rodzaj pliku<select id="type"><option value="">Wszystkie rodzaje</option>
$typeOptions
</select></label>
<label>Metoda wykrycia / kategoria<select id="met"><option value="">Wszystkie metody</option>
$methodOptions
</select></label>
<label class="grow">Szukaj<input id="q" type="search" placeholder="nazwa pliku, ścieżka, podpis, hash, rozszerzenie (np. .dll)"></label>
<button type="button" id="reset">Pokaż wszystkie</button>
</div>

<nav class="tabs">
<button type="button" data-tab="files" class="on">Pliki z zagrożeń (<span id="cntF">$fileTotal</span>/$fileTotal)</button>
<button type="button" data-tab="results">Wszystkie wyniki (<span id="cntR">$rowTotal</span>/$rowTotal)</button>
<button type="button" data-tab="legend">Legenda metod</button>
</nav>

<section id="tab-files" class="panel">
<div class="toolbar"><button type="button" id="expand">Rozwiń widoczne</button><button type="button" id="collapse">Zwiń wszystkie</button></div>
$($fileCards -join "`n")
<p class="empty" id="emptyF" hidden>Brak plików spełniających wybrane filtry.</p>
</section>

<section id="tab-results" class="panel">
<table id="results"><thead><tr><th>Kategoria (metoda)</th><th>Poziom</th><th>Wynik</th><th>Opis</th><th>Szczegóły</th></tr></thead>
<tbody>$($rows -join "`n")</tbody></table>
<p class="empty" id="emptyR" hidden>Brak wyników spełniających wybrane filtry.</p>
</section>

<section id="tab-legend" class="panel">
<h4>Metody wykrycia - skąd skaner wyciąga pliki</h4>
<p class="meta">Każdy plik w zakładce „Pliki z zagrożeń" ma listę metod, którymi został znaleziony, wraz z miejscem w systemie, gdzie można to ręcznie sprawdzić. Plik znaleziony kilkoma niezależnymi metodami jest bardziej wiarygodnym wskaźnikiem.</p>
<table><thead><tr><th>Metoda</th><th>Gdzie to sprawdzić ręcznie</th><th>Plików</th></tr></thead><tbody>
$($legendRows -join "`n")
</tbody></table>
</section>

<p class="foot">Skaner działa w trybie tylko do odczytu. Nie zatrzymuje procesów, nie usuwa plików i nie zmienia konfiguracji systemu.</p>
<script>
$js
</script>
</body></html>
"@

Set-Content -LiteralPath $reportPath -Value $html -Encoding UTF8

# podsumowanie w konsoli
Write-Host ""
Write-Host ("=" * 78) -ForegroundColor Cyan
Write-Host " PODEJRZANE WPISY (Wysoki / Średni / Niski)" -ForegroundColor Cyan
Write-Host ("=" * 78) -ForegroundColor Cyan
$i = 0
foreach ($f in ($sorted | Where-Object { $_.Severity -ne 'Info' })) {
    $i++
    $color = switch ($f.Severity) { 'Wysoki' { 'Red' } 'Średni' { 'Yellow' } default { 'Gray' } }
    Write-Host ("[{0}] [{1}] {2}: {3}" -f $i, $f.Severity.ToUpper(), $f.Category, $f.Title) -ForegroundColor $color
    Write-Host ("      " + $f.Details) -ForegroundColor DarkGray
    $ev = ([string]$f.Evidence -split "`n" | Select-Object -First 4) -join "`n      "
    if ($ev) { Write-Host ("      " + $ev) }
}
if ($i -eq 0) { Write-Host "Nie znaleziono podejrzanych wpisów." -ForegroundColor Green }

$topFiles = @($FileReports | Where-Object { $_.Severity -in @('Wysoki','Średni') } | Sort-Object Score -Descending | Select-Object -First 10)
if ($topFiles.Count -gt 0) {
    Write-Host ""
    Write-Host " NAJWAŻNIEJSZE PLIKI (z metodami, którymi je znaleziono)" -ForegroundColor Cyan
    foreach ($tf in $topFiles) {
        $tc = 'Yellow'; if ($tf.Severity -eq 'Wysoki') { $tc = 'Red' }
        Write-Host ("[{0}] {1}" -f $tf.Severity.ToUpper(), $tf.Path) -ForegroundColor $tc
        Write-Host ("      znaleziono przez: " + ($tf.Methods -join ', ')) -ForegroundColor DarkGray
    }
}

Write-Host ""
Write-Host ("=" * 78) -ForegroundColor Cyan
Write-Host ("Wysoki: {0}   Średni: {1}   Niski: {2}   Info: {3}   Pliki w raporcie: {4}" -f $counts.Wysoki, $counts.Średni, $counts.Niski, $counts.Info, $FileReports.Count) -ForegroundColor Cyan
Write-Host "`nSkanowanie zakończone." -ForegroundColor Green
Write-Host "Raport zapisano tutaj: $reportPath" -ForegroundColor Cyan
Write-Host "Pamiętaj: wyniki wymagają ręcznej weryfikacji."
Start-Process $reportPath
