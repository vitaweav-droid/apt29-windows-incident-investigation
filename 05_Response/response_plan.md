# Incident Response Plan

## Verdict

**Confirmed multi-host Windows compromise** in the supplied adversary-emulation dataset.

## Immediate containment priorities

1. Isolate `SCRANTON` and `NASHUA` from normal network access while preserving management/forensic access.
2. Disable or contain `DMEVALS\pbeesly`; revoke active sessions/tokens and rotate credentials through a clean administrative path.
3. Block or tightly restrict communication with `192.168.0.4` and review WebDAV / TCP 8443 telemetry across the environment.
4. Restrict unauthorized WinRM, SMB administrative shares, and PsExec-style remote administration while maintaining approved break-glass access.
5. Hunt enterprise-wide for the observed service, Startup artifacts, PsExec service lineage, archive names, and secure-deletion activity.

## Evidence preservation before destructive remediation

Preserve:
- raw Windows/Sysmon/PowerShell logs;
- process trees and command lines;
- `javamtsup` service configuration;
- `hostui.lnk`, related `hostui.*` files, and hashes where available;
- `.pfx` artifacts and certificate-store context;
- PsExec/PSEXESVC artifacts;
- `python.exe`, `Rar.exe`, `sdelete64.exe` artifacts and hashes;
- WebDAV/network/proxy/firewall telemetry;
- volatile network connections and active sessions where possible.

## Eradication

After evidence preservation and scope validation:
- remove unauthorized services and Startup persistence;
- remove malicious or unapproved payloads/tools;
- revoke/replace exposed certificates or private keys;
- reset affected credentials from a trusted system;
- remove unauthorized remote-administration mechanisms;
- review local administrators, services, scheduled tasks, Run/Startup locations, WMI persistence, and PowerShell profiles;
- patch/harden systems where the attack path relied on preventable configuration weaknesses.

## Recovery

Before reconnecting hosts:
- verify persistence removal;
- validate endpoint integrity with EDR/AV and forensic checks;
- confirm no unexplained outbound connections;
- validate identity/session resets;
- re-enable access progressively;
- monitor for recurrence using the detections in this repository.

## Closure criteria

Do not close until:
- scope is validated;
- affected credentials/keys are remediated;
- persistence is removed;
- hosts are clean and recovered;
- hunting returns no unexplained related activity;
- detection gaps and lessons learned are documented.
