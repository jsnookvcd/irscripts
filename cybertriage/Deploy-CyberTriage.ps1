<#
.SYNOPSIS
    Vendetta Cyber - Cyber Triage Collector deployment for CrowdStrike Falcon RTR.

.DESCRIPTION
    Runs as an RTR custom script (runscript -CloudFile). Expects the put file
    CT-Collector.zip (CyberTriageCollector.exe, CyberTriageCollector_Vista.exe,
    CollectorConfig.yaml) to have been dropped on the host with the RTR "put" command.

    Start   : extracts the package to a working folder, verifies binary hashes,
              deletes the put file, and launches the collector as a detached SYSTEM
              process (WMI, with an on-demand scheduled task as fallback) so it
              survives the RTR session and the runscript timeout. The collector writes locally, uploads to S3 using
              CollectorConfig.yaml, and deletes its local output after a successful
              upload. The runner then removes the S3 credentials file, the binaries,
              the scheduled task and itself.
    Status  : reports whether the collector is running, the upload result, and any
              output left on disk.
    Cleanup : removes the working folder and scheduled task. Leftover output (failed
              upload) is kept unless -Force is given.

.EXAMPLE
    put CT-Collector.zip
    runscript -CloudFile="Deploy-CyberTriage" -CommandLine="-CaseId CASE01"

.EXAMPLE
    runscript -CloudFile="Deploy-CyberTriage" -CommandLine="-Action Status"

.NOTES
    Collector version: Cyber Triage 3.18.0
    Compatible with Windows PowerShell 2.0 through 5.1 (RTR uses Windows PowerShell).
#>
[CmdletBinding()]
param(
    [ValidateSet('Start', 'Status', 'Cleanup')]
    [string]$Action = 'Start',

    # Case tag. When set, the collector host name becomes <CaseId>-<COMPUTERNAME>,
    # which is used in the S3 object name and shown as the host in Cyber Triage.
    [string]$CaseId = '',

    # Skip the full file system scan (faster, less comprehensive).
    [switch]$Fast,

    # Also collect $MFT and/or $UsnJrnl:$J.
    [switch]$Mft,
    [switch]$UsnJrnl,

    # Optional password to encrypt the collector output before upload.
    [string]$EncryptPassword = '',

    # Any further collector arguments, passed through verbatim.
    # Example: -ExtraArgs "--reference_date 2026-11-01"
    [string]$ExtraArgs = '',

    # Path to CT-Collector.zip if it is not in the RTR working directory, C:\ or C:\Windows\Temp.
    [string]$PackagePath = '',

    [string]$WorkRoot = (Join-Path $env:ProgramData 'Vendetta\CyberTriage'),

    # Minimum free space (GB) on the working drive. The collector stages output locally before upload.
    [int]$MinFreeGB = 5,

    # Run the collector at below-normal CPU priority.
    [switch]$LowPriority,

    # Start: relaunch even if a previous run left output. Cleanup: also delete un-uploaded output.
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$TaskName    = 'Vendetta-CyberTriage-Collector'
$PackageName = 'CT-Collector.zip'

# SHA256 of the binaries shipped in CT-Collector.zip (Cyber Triage 3.18.0, Vendetta AWS build).
$KnownHashes = @{
    'CyberTriageCollector.exe'       = 'C15135FB2C282AA4A7C267B07EA32F716B2346AEB653A580D67596D01A2AA190'
    'CyberTriageCollector_Vista.exe' = 'B9BE402DD45FC9BAF190193BB463A4A872EDF9622817BDF9BE9A5AF30C68E175'
}

$BinDir     = Join-Path $WorkRoot 'bin'
$TmpDir     = Join-Path $WorkRoot 'tmp'
$LogFile    = Join-Path $WorkRoot 'collector.log'
$StatusFile = Join-Path $WorkRoot 'status.txt'
$Runner     = Join-Path $WorkRoot 'run.cmd'
$TaskXml    = Join-Path $WorkRoot 'task.xml'
$OurFiles   = @('bin', 'tmp', 'collector.log', 'status.txt', 'run.cmd', 'deploy.log', 'task.xml')

function Write-Out([string]$Msg) {
    $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Msg
    Write-Output $line
    if (Test-Path $WorkRoot) { Add-Content -Path (Join-Path $WorkRoot 'deploy.log') -Value $line -ErrorAction SilentlyContinue }
}

function Get-Sha256([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [System.IO.File]::OpenRead($Path)
    try { return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '') }
    finally { $fs.Close(); $sha.Clear() }
}

function Expand-Zip([string]$Zip, [string]$Dest) {
    if (-not (Test-Path $Dest)) { New-Item -ItemType Directory -Path $Dest -Force | Out-Null }
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
        $archive = [System.IO.Compression.ZipFile]::OpenRead($Zip)
        try {
            foreach ($entry in $archive.Entries) {
                if ([string]::IsNullOrEmpty($entry.Name)) { continue }
                # Flatten any folder structure inside the zip.
                $target = Join-Path $Dest $entry.Name
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $true)
            }
        } finally { $archive.Dispose() }
    } catch {
        # .NET 4.5 not available (older hosts): fall back to the Shell COM object.
        $shell = New-Object -ComObject Shell.Application
        $items = $shell.NameSpace($Zip).Items()
        $shell.NameSpace($Dest).CopyHere($items, 0x14)
        Get-ChildItem -Path $Dest -Recurse | Where-Object { -not $_.PSIsContainer -and $_.DirectoryName -ne $Dest } |
            ForEach-Object { Move-Item -Path $_.FullName -Destination $Dest -Force }
    }
}

function Get-CollectorProcess {
    Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like 'CyberTriageCollector*' }
}

function Get-LeftoverOutput {
    if (-not (Test-Path $WorkRoot)) { return @() }
    @(Get-ChildItem -Path $WorkRoot -Force -ErrorAction SilentlyContinue | Where-Object { $OurFiles -notcontains $_.Name })
}

# Native tools (schtasks, icacls) write warnings to stderr. Under EAP=Stop, Windows
# PowerShell 5.1 turns redirected stderr into a terminating error, so relax it locally.
function Invoke-Native {
    $ErrorActionPreference = 'Continue'
    $exe = $args[0]
    $rest = @()
    if ($args.Count -gt 1) { $rest = $args[1..($args.Count - 1)] }
    $out = & $exe @rest 2>&1 | ForEach-Object { "$_" }
    $script:NativeExit = $LASTEXITCODE
    return ($out -join ' ')
}

function Remove-Task {
    Invoke-Native schtasks.exe /Delete /TN $TaskName /F | Out-Null
}

# ---------------------------------------------------------------- privilege check
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Output 'ERROR: must run elevated (RTR runs as SYSTEM).'
    exit 1
}

# ---------------------------------------------------------------- STATUS
if ($Action -eq 'Status') {
    $host_ = $env:COMPUTERNAME
    $proc = @(Get-CollectorProcess)
    if ($proc.Count -gt 0) {
        $p = $proc[0]
        $mins = [math]::Round(((Get-Date) - $p.StartTime).TotalMinutes, 1)
        Write-Output ("{0}: RUNNING  pid={1}  elapsed={2} min  ws={3} MB" -f $host_, $p.Id, $mins, [math]::Round($p.WorkingSet64 / 1MB))
    } elseif (Test-Path $StatusFile) {
        Write-Output "${host_}: NOT RUNNING"
    } else {
        Write-Output "${host_}: NO DEPLOYMENT FOUND in $WorkRoot"
        exit 0
    }

    if (Test-Path $StatusFile) { Write-Output '--- status.txt'; Get-Content $StatusFile }

    if (Test-Path $LogFile) {
        $log = Get-Content $LogFile -ErrorAction SilentlyContinue
        $text = $log -join "`n"
        if ($text -match 'successfully uploaded and ha(s|ve) been deleted from disk' -or $text -match 'Final output files were successfully uploaded') {
            Write-Output 'RESULT: UPLOAD SUCCEEDED'
        } elseif ($text -match 'Failed to upload|error occurred during file upload') {
            Write-Output 'RESULT: UPLOAD FAILED (output kept on disk, see below)'
        } elseif ($proc.Count -eq 0 -and $text -match 'saved to disk') {
            Write-Output 'RESULT: OUTPUT SAVED TO DISK ONLY'
        }
        $s3 = $log | Select-String -Pattern 'saved to S3' -Context 0, 3
        if ($s3) { Write-Output '--- S3 object'; $s3 | ForEach-Object { $_.Line; $_.Context.PostContext } }
        Write-Output '--- collector.log (last 20 lines)'
        $log | Select-Object -Last 20
    }

    $left = Get-LeftoverOutput
    if ($left.Count -gt 0) {
        Write-Output '--- output on disk (retrieve with RTR get if the upload failed)'
        $left | ForEach-Object {
            if ($_.PSIsContainer) { Write-Output ("  [dir] {0}" -f $_.FullName) }
            else { Write-Output ("  {0}  {1:N1} MB" -f $_.FullName, ($_.Length / 1MB)) }
        }
    }
    exit 0
}

# ---------------------------------------------------------------- CLEANUP
if ($Action -eq 'Cleanup') {
    $proc = @(Get-CollectorProcess)
    if ($proc.Count -gt 0) {
        if (-not $Force) { Write-Output 'Collector is still running. Re-run with -Force to stop it and clean up.'; exit 1 }
        $proc | Stop-Process -Force
        Start-Sleep -Seconds 3
    }
    Remove-Task
    $left = Get-LeftoverOutput
    if ($left.Count -gt 0 -and -not $Force) {
        foreach ($f in $OurFiles) { Remove-Item -Path (Join-Path $WorkRoot $f) -Recurse -Force -ErrorAction SilentlyContinue }
        Write-Output 'Removed binaries, config and logs. Output that was never uploaded is still present:'
        $left | ForEach-Object { Write-Output "  $($_.FullName)" }
        Write-Output 'Retrieve it with RTR get, then run Cleanup -Force.'
        exit 0
    }
    Remove-Item -Path $WorkRoot -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($p in @((Join-Path 'C:\' $PackageName), (Join-Path $env:windir "Temp\$PackageName"))) {
        Remove-Item -Path $p -Force -ErrorAction SilentlyContinue
    }
    Write-Output "Cleanup complete on $env:COMPUTERNAME."
    exit 0
}

# ---------------------------------------------------------------- START
# Refuse to double-launch.
if (@(Get-CollectorProcess).Count -gt 0) {
    Write-Output "Collector already running on $env:COMPUTERNAME. Use -Action Status."
    exit 1
}
if ((Get-LeftoverOutput).Count -gt 0 -and -not $Force) {
    Write-Output "Previous output still present in $WorkRoot (likely a failed upload). Retrieve it or use -Force."
    exit 1
}

# OS selection. XP/2003 builds cannot upload to S3.
$ver = [Environment]::OSVersion.Version
if ($ver.Major -lt 6) {
    Write-Output "ERROR: Windows $ver (XP/2003) is not supported for S3 upload. Collect this host manually."
    exit 1
}
$exeName = 'CyberTriageCollector.exe'
if ($ver.Major -eq 6 -and $ver.Minor -eq 0) { $exeName = 'CyberTriageCollector_Vista.exe' }

# Locate the put file.
$candidates = @()
if ($PackagePath) { $candidates += $PackagePath }
$candidates += @((Join-Path (Get-Location).Path $PackageName), (Join-Path 'C:\' $PackageName), (Join-Path $env:windir "Temp\$PackageName"))
$pkg = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $pkg) {
    Write-Output "ERROR: $PackageName not found. Run 'put $PackageName' in the RTR session first. Looked in:"
    $candidates | ForEach-Object { Write-Output "  $_" }
    exit 1
}

# Disk space check on the working drive.
$driveLetter = (Split-Path -Qualifier $WorkRoot)
$disk = Get-WmiObject -Class Win32_LogicalDisk -Filter "DeviceID='$driveLetter'"
$freeGB = [math]::Round($disk.FreeSpace / 1GB, 1)
if ($freeGB -lt $MinFreeGB) {
    Write-Output "ERROR: only $freeGB GB free on $driveLetter (minimum $MinFreeGB). Use -WorkRoot on a larger drive or lower -MinFreeGB."
    exit 1
}

# Prepare working folder (restricted to SYSTEM and Administrators).
if (Test-Path $WorkRoot) {
    foreach ($f in $OurFiles) { Remove-Item -Path (Join-Path $WorkRoot $f) -Recurse -Force -ErrorAction SilentlyContinue }
    if ($Force) { Get-LeftoverOutput | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }
}
New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null
Invoke-Native icacls.exe $WorkRoot /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

Write-Out "Host $env:COMPUTERNAME, Windows $ver, $freeGB GB free on $driveLetter"
Write-Out "Package: $pkg"

Expand-Zip -Zip $pkg -Dest $BinDir
Remove-Item -Path $pkg -Force -ErrorAction SilentlyContinue   # put file holds S3 credentials

$exePath = Join-Path $BinDir $exeName
$cfgPath = Join-Path $BinDir 'CollectorConfig.yaml'
foreach ($req in @($exePath, $cfgPath)) {
    if (-not (Test-Path $req)) { Write-Out "ERROR: $req missing from package."; exit 1 }
}

# Integrity check.
$hash = Get-Sha256 $exePath
if ($KnownHashes.ContainsKey($exeName) -and $hash -ne $KnownHashes[$exeName]) {
    Write-Out "ERROR: hash mismatch on $exeName ($hash). Aborting."
    Remove-Item -Path $BinDir -Recurse -Force -ErrorAction SilentlyContinue
    exit 1
}
Write-Out "Verified $exeName SHA256 $hash"

# Optional output encryption goes in the YAML so the password never hits a command line.
if ($EncryptPassword) {
    $pw = $EncryptPassword -replace "'", "''"
    Add-Content -Path $cfgPath -Value ("`r`nencrypt_outfile : '{0}'" -f $pw)
}

# Pre-flight S3 reachability (warning only; the collector keeps output on disk if upload fails).
$bucket = $null; $region = 'us-east-1'
foreach ($line in (Get-Content $cfgPath)) {
    if ($line -match '^\s*s3_Bucket\s*:\s*(\S+)') { $bucket = $Matches[1] }
    if ($line -match '^\s*s3_Region\s*:\s*(\S+)') { $region = $Matches[1] }
}
$s3Ok = $false
if ($bucket) {
    $s3Host = "$bucket.s3.$region.amazonaws.com"
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect($s3Host, 443, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne(5000, $false) -and $tcp.Connected) { $s3Ok = $true; Write-Out "S3 reachable: $s3Host`:443" }
        $tcp.Close()
    } catch { Write-Out "S3 connectivity test error for ${s3Host}: $($_.Exception.Message)" }
}

# The collector aborts at start when S3 is configured but unreachable, so fall back to a
# local collection: drop the S3 settings (and the keys) and split output for RTR get.
$localMode = $false
if (-not $s3Ok) {
    $localMode = $true
    $keep = @(Get-Content $cfgPath | Where-Object { $_ -match '^\s*encrypt_outfile\s*:' })
    Remove-Item -Path $cfgPath -Force
    if ($keep.Count -gt 0) { Set-Content -Path $cfgPath -Value $keep -Encoding ASCII }
    Write-Out "LOCAL MODE: S3 unreachable. S3 config removed; output stays in $WorkRoot\CyberTriageOutput in 1.5 GB segments for RTR get."
}

# Build collector arguments.
$ctArgs = @('--tempdir', "`"$TmpDir`"")
if (Test-Path $cfgPath) { $ctArgs = @('--ct_config', "`"$cfgPath`"") + $ctArgs }
if ($localMode) { $ctArgs += '--split_output_file' }
if ($CaseId) {
    $tag = ($CaseId -replace '[^A-Za-z0-9_-]', '')
    $ctArgs += @('--hostname_override', "$tag-$env:COMPUTERNAME")
}
if ($Fast)    { $ctArgs += '--fast' }
if ($Mft)     { $ctArgs += '--mft' }
if ($UsnJrnl) { $ctArgs += '--usnjrnl' }
if ($ExtraArgs) { $ctArgs += $ExtraArgs }
$argString = $ctArgs -join ' '

$launch = "`"$exePath`" $argString"
if ($LowPriority) { $launch = "start `"`" /b /wait /belownormal $launch" }

# Runner: collect + upload, then strip credentials and binaries and remove the task.
$runnerBody = @"
@echo off
setlocal
cd /d "$WorkRoot"
echo STARTED=%date% %time%> "$StatusFile"
echo HOST=%COMPUTERNAME%>> "$StatusFile"
$launch >> "$LogFile" 2>&1
set RC=%ERRORLEVEL%
echo EXITCODE=%RC%>> "$StatusFile"
echo FINISHED=%date% %time%>> "$StatusFile"
rd "$BinDir\CyberTriageOutput" >nul 2>&1
if exist "$BinDir\CyberTriageOutput" move "$BinDir\CyberTriageOutput" "$WorkRoot\CyberTriageOutput" >nul 2>&1
del /f /q "$cfgPath" >nul 2>&1
rd /s /q "$BinDir" >nul 2>&1
rd /s /q "$TmpDir" >nul 2>&1
schtasks /Delete /TN "$TaskName" /F >nul 2>&1
del /f /q "$TaskXml" >nul 2>&1
(goto) 2>nul & del /f /q "%~f0"
"@
Set-Content -Path $Runner -Value $runnerBody -Encoding ASCII

# On-demand SYSTEM task defined in XML so it runs on battery, ignores idle state and has
# no execution time limit (schtasks /SC defaults would leave laptops "Queued").
$runnerXml = [System.Security.SecurityElement]::Escape($Runner)
$workXml   = [System.Security.SecurityElement]::Escape($WorkRoot)
$taskBody = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Vendetta Cyber - Cyber Triage collection</Description></RegistrationInfo>
  <Principals>
    <Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>$runnerXml</Command><WorkingDirectory>$workXml</WorkingDirectory></Exec>
  </Actions>
</Task>
"@
Set-Content -Path $TaskXml -Value $taskBody -Encoding Unicode

# Launch the runner as a detached SYSTEM process through WMI so it outlives the RTR session.
# Falls back to the on-demand scheduled task if WMI process creation fails.
Remove-Task
$launched = $false
try {
    $wmi = ([wmiclass]'root\cimv2:Win32_Process').Create("cmd.exe /c `"$Runner`"", $WorkRoot, $null)
    if ($wmi.ReturnValue -eq 0) { $launched = $true; Write-Out "Runner started via WMI (cmd pid $($wmi.ProcessId))" }
    else { Write-Out "WMI process create returned $($wmi.ReturnValue); falling back to scheduled task" }
} catch { Write-Out "WMI launch failed: $($_.Exception.Message); falling back to scheduled task" }

if (-not $launched) {
    $create = Invoke-Native schtasks.exe /Create /TN $TaskName /XML $TaskXml /F
    $q = Invoke-Native schtasks.exe /Query /TN $TaskName
    if ($script:NativeExit -ne 0) { Write-Out "ERROR: could not create scheduled task: $create"; exit 1 }
    $run = Invoke-Native schtasks.exe /Run /TN $TaskName
    if ($script:NativeExit -ne 0) { Write-Out "ERROR: could not start scheduled task: $run"; exit 1 }
    Write-Out 'Runner started via scheduled task'
}

# Confirm the collector actually started.
$started = $false
for ($i = 0; $i -lt 15; $i++) {
    Start-Sleep -Seconds 2
    $p = @(Get-CollectorProcess)
    if ($p.Count -gt 0) { $started = $true; Write-Out "Collector started (pid $($p[0].Id)). Args: $argString"; break }
}
if (-not $started) {
    Write-Out 'WARNING: collector process not seen after 30s. Check with -Action Status.'
    if (Test-Path $StatusFile) { Get-Content $StatusFile }
    if (Test-Path $LogFile) { Get-Content $LogFile | Select-Object -Last 15 }
    exit 1
}
Write-Out "Deployment launched on $env:COMPUTERNAME. Check progress: runscript -CloudFile=`"Deploy-CyberTriage`" -CommandLine=`"-Action Status`""
exit 0
