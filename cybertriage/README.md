# Cyber Triage Collector via Falcon RTR

Vendetta Cyber. Cyber Triage 3.18.0, S3 upload build.

## Files

- **CT-Collector.zip**: RTR put file. Contains CyberTriageCollector.exe (Windows 7 / 2008 R2 and later) and CollectorConfig.yaml (S3 bucket and upload keys). The Vista/2008 build was left out to stay under the browser upload limit.
- **Deploy-CyberTriage.ps1**: RTR custom script.

## One-time setup in Falcon

1. Host setup and management > Response scripts and files > Put files: upload `CT-Collector.zip` with the name `CT-Collector.zip`.
2. Custom scripts: upload `Deploy-CyberTriage.ps1` as a Windows PowerShell script named `Deploy-CyberTriage`. Requires RTR Administrator.

## Single host (RTR console)

```
cd C:\
put CT-Collector.zip
runscript -CloudFile="Deploy-CyberTriage" -CommandLine="-CaseId CASE01"
```

The script returns within about 40 seconds. The collector keeps running as a detached SYSTEM process launched through WMI, so it survives the end of the RTR session.

Check progress (any later RTR session):

```
runscript -CloudFile="Deploy-CyberTriage" -CommandLine="-Action Status"
```

## Options (-CommandLine)

- `-CaseId CASE01`: host name becomes CASE01-<COMPUTERNAME> in the S3 object name and in Cyber Triage.
- `-Fast`: skip the full file system scan.
- `-Mft` / `-UsnJrnl`: also collect $MFT and $UsnJrnl:$J.
- `-LowPriority`: below-normal CPU priority (production servers).
- `-EncryptPassword <pw>`: encrypt the output before upload (written to the YAML, removed after the run).
- `-ExtraArgs "--reference_date 2026-11-01"`: pass any other collector argument.
- `-WorkRoot D:\VCD-CT`: stage on another drive. Default is C:\ProgramData\Vendetta\CyberTriage.
- `-MinFreeGB 5`: free space floor before launch.
- `-Action Cleanup [-Force]`: remove the working folder and task. Without -Force, un-uploaded output is kept.

## Batch (PSFalcon)

```powershell
Import-Module PSFalcon
Request-FalconToken -ClientId '<id>' -ClientSecret '<secret>'
$Ids   = Get-FalconHost -Filter "hostname:['HOST1','HOST2']"
$Batch = Start-FalconSession -Id $Ids -Timeout 120
Invoke-FalconAdminCommand -BatchId $Batch.batch_id -Command put -Argument 'CT-Collector.zip' -Timeout 120
Invoke-FalconAdminCommand -BatchId $Batch.batch_id -Command runscript `
  -Argument '-CloudFile="Deploy-CyberTriage" -CommandLine="-CaseId CASE01 -LowPriority"' -Timeout 120
```

Status across the batch:

```powershell
Invoke-FalconAdminCommand -BatchId $Batch.batch_id -Command runscript `
  -Argument '-CloudFile="Deploy-CyberTriage" -CommandLine="-Action Status"' -Timeout 60
```

## What happens on the host

1. Checks elevation, OS (XP/2003 refused, Vista/2008 gets the Vista build), free disk, and existing runs.
2. Extracts the package to the working folder (ACL limited to SYSTEM and Administrators) and deletes the put file.
3. Verifies the collector SHA256 against the hashes pinned in the script.
4. Tests TCP 443 to the S3 bucket endpoint. If it is blocked, the script switches to local mode: it deletes CollectorConfig.yaml (and the S3 keys) and adds `--split_output_file`, because the collector aborts at start (exit 101006) when S3 is configured but unreachable. Output then stays on the host in 1.5 GB segments.
5. Starts the runner through WMI `Win32_Process.Create` as SYSTEM. If WMI fails it falls back to an on-demand SYSTEM task `Vendetta-CyberTriage-Collector` registered from XML (battery and idle conditions off).
6. In S3 mode the collector stages output locally, uploads to S3, and deletes local output after a successful upload. In local mode it writes the segments to disk only.
7. The runner moves any un-uploaded output out of bin to the working folder, then deletes CollectorConfig.yaml, the binaries, the temp folder, the task, and itself. collector.log and status.txt remain until Cleanup.

In local mode, or if an upload fails partway, the output stays in `<WorkRoot>\CyberTriageOutput`. Status lists the path; pull it with `get` (4 GB limit per file) or rerun after fixing egress, then run Cleanup -Force.

## Pinned hashes (SHA256)

- CyberTriageCollector.exe: C15135FB2C282AA4A7C267B07EA32F716B2346AEB653A580D67596D01A2AA190
- CyberTriageCollector_Vista.exe: B9BE402DD45FC9BAF190193BB463A4A872EDF9622817BDF9BE9A5AF30C68E175

Update `$KnownHashes` in the script when the collector is re-extracted.
