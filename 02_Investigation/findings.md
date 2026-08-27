# Confirmed Findings

## F01 - Initial Execution
**Status:** Confirmed

SCRANTON executed a suspicious .scr payload from C:\ProgramData\victim under DMEVALS\pbeesly, launched by explorer.exe.

**Primary evidence:** Sysmon Event 1 at 02:55:56.157

## F02 - Privilege Escalation
**Status:** Confirmed

A process chain involving sdclt.exe transitioned from Medium to High integrity, then spawned control.exe and hidden PowerShell.

**Primary evidence:** Sysmon Event 1 at 02:58:42-02:58:44

## F03 - PowerShell Payload Execution
**Status:** Confirmed

High-integrity PowerShell read pixel data from monkey.png, reconstructed bytes, and executed the resulting content with IEX.

**Primary evidence:** Sysmon Event 1 + PowerShell 4104

## F04 - Persistence - Windows Service
**Status:** Confirmed

An auto-start LocalSystem service named Java(TM) Virtual Machine Support Service pointed to javamtsup.exe and later executed as SYSTEM.

**Primary evidence:** Sysmon 12/13 + System 7045 + Sysmon 1

## F05 - Persistence - Startup Folder
**Status:** Confirmed

PowerShell created hostui.lnk in the all-users Startup folder; the hostui execution chain later ran after logon.

**Primary evidence:** Sysmon 11 + Sysmon 1

## F06 - Private-Key Collection
**Status:** Confirmed

PowerShell enumerated LocalMachine certificates, attempted Export-PfxCertificate, and produced a .pfx artifact.

**Primary evidence:** PowerShell 4104 + Sysmon 11

## F07 - Collection / Exfiltration on SCRANTON
**Status:** Confirmed

Downloads were archived to OfficeSupplies.7z, mapped to a WebDAV share at 192.168.0.4, copied to that share, and then deleted locally.

**Primary evidence:** PowerShell 4104/800 + Sysmon 11/23 + rundll32 WebDAV activity

## F08 - WinRM Lateral Movement
**Status:** Confirmed

PowerShell Invoke-Command targeted NASHUA; wsmprovhost.exe executed on NASHUA under the same user context.

**Primary evidence:** PowerShell 4104/4103 + Sysmon 1

## F09 - PsExec Lateral Movement
**Status:** Confirmed

PsExec64 targeted NASHUA, leading to PSEXESVC.exe under services.exe and python.exe execution on the second host.

**Primary evidence:** Sysmon 1 on SCRANTON and NASHUA

## F10 - Collection / Staging on NASHUA
**Status:** Confirmed

PowerShell recursively searched for sensitive file types/names, created working.zip, and RAR password-protected the staging archive.

**Primary evidence:** PowerShell 4104 + Sysmon 11 + Sysmon 1

## F11 - Indicator Removal
**Status:** Confirmed

SDelete removed Rar.exe and staged archives on NASHUA; earlier SDelete activity removed the initial SCRANTON payload and other artifacts.

**Primary evidence:** Sysmon 1/23 + PowerShell telemetry
