param(
    [Parameter(Mandatory=$true)]
    [string]$Path
)

function Read-JsonLines {
    param([string]$FilePath)
    Get-Content -LiteralPath $FilePath -ReadCount 1000 | ForEach-Object {
        foreach ($line in $_) {
            try { $line | ConvertFrom-Json } catch {}
        }
    }
}

Write-Host "`n[1] Host summary" -ForegroundColor Cyan
Read-JsonLines $Path |
    Group-Object Hostname |
    Sort-Object Count -Descending |
    Select-Object Count, Name |
    Format-Table -AutoSize

Write-Host "`n[2] Suspicious process pivots" -ForegroundColor Cyan
$patterns = '3aka3\.scr|sdclt\.exe|control\.exe|javamtsup|hostui|PsExec|PSEXESVC|Rar\.exe|sdelete64\.exe|python\.exe'
Read-JsonLines $Path |
    Where-Object {
        $_.EventID -eq 1 -and (
            $_.Image -match $patterns -or
            $_.CommandLine -match $patterns -or
            $_.ParentImage -match $patterns
        )
    } |
    Select-Object UtcTime, Hostname, User, Image, CommandLine, ParentImage, IntegrityLevel |
    Sort-Object UtcTime |
    Format-Table -Wrap

Write-Host "`n[3] PowerShell script-block pivots" -ForegroundColor Cyan
$psPatterns = 'Export-PfxCertificate|Invoke-Command|Compress-Archive|Compress-7Zip|Copy-Item.*WebDav|ChildItem.*USERPROFILE'
Read-JsonLines $Path |
    Where-Object {
        $_.EventID -eq 4104 -and $_.Message -match $psPatterns
    } |
    Select-Object EventTime, Hostname, AccountName, Message |
    Format-List

Write-Host "`n[4] Key file-creation/deletion pivots" -ForegroundColor Cyan
$filePatterns = '\.pfx$|OfficeSupplies\.7z$|working\.zip$|hostui\.lnk$|Rar\.exe$'
Read-JsonLines $Path |
    Where-Object {
        $_.EventID -in 11,23 -and $_.TargetFilename -match $filePatterns
    } |
    Select-Object UtcTime, Hostname, EventID, Image, TargetFilename |
    Sort-Object UtcTime |
    Format-Table -AutoSize

Write-Host "`n[5] Network pivots" -ForegroundColor Cyan
Read-JsonLines $Path |
    Where-Object {
        $_.EventID -eq 3 -and (
            $_.DestinationIp -eq '192.168.0.4' -or
            $_.Image -match 'python\.exe$'
        )
    } |
    Select-Object UtcTime, Hostname, User, Image, DestinationIp, DestinationPort, Protocol |
    Sort-Object UtcTime |
    Format-Table -AutoSize
