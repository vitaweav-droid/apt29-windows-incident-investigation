# Threat Hunting Plan

## Identity pivots
- `DMEVALS\pbeesly`
- other hosts receiving logons or remote-service activity from the same account

## Host artifacts
- `javamtsup.exe`
- service key `HKLM\System\CurrentControlSet\Services\javamtsup`
- `hostui.lnk`, `hostui.bat`, `hostui.exe`
- suspicious `.pfx` creation in user download directories
- `PSEXESVC.exe`
- executables under `C:\Windows\Temp`
- `OfficeSupplies.7z`, `working.zip`
- `Rar.exe`, `sdelete64.exe`

## Behavioral pivots
- `sdclt.exe -> control.exe -> powershell.exe`
- PowerShell with `bypass` + hidden execution
- `Export-PfxCertificate`
- `Invoke-Command -ComputerName`
- PsExec with explicit credentials
- `PSEXESVC.exe -> executable in Windows\Temp`
- recursive file searches for document/mail/password-related names
- password-protected archive creation
- SDelete shortly after archive/tool execution

## Network pivots
- WebDAV activity involving `192.168.0.4`
- repeated connections to `192.168.0.4:8443`
- WinRM/SMB source-target pairs involving SCRANTON and NASHUA

## Goal

Expand or reduce the confirmed scope using evidence. Do not label a host compromised solely because it contains a matching benign tool or network connection.
