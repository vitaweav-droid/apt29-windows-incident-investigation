# Detection Engineering Notes

The Sigma rules in this directory are derived from **confirmed behaviors in the dataset**.

## Validation status

The rules have been syntax-parsed as YAML and manually validated against the observed event patterns. They have **not** been compiled and executed against a production SIEM backend.

| Rule | Log source | Key fields | Rationale | FP risk | Validation plan |
|---|---|---|---|---|---|
| UAC chain -> PowerShell | Windows process creation | Image, ParentImage, CommandLine | control.exe spawning hidden/bypass PowerShell is unusual and correlated with the observed sdclt elevation chain | Low-Medium | Test against 30 days of endpoint process telemetry; allow-list known management tools |
| PFX export via PowerShell | PowerShell Script Block | ScriptBlockText | Private-key export is high-impact credential access | Medium | Validate PKI/admin automation and certificate-management servers |
| PsExec with credentials | Windows process creation | Image, CommandLine | Remote PsExec with `-u/-p` exposes strong lateral-movement intent | Medium | Baseline helpdesk/admin PsExec use; alert on new source/target pairs |
| PSEXESVC -> Temp payload | Windows process creation | ParentImage, Image | Remote service spawning an executable from Windows Temp is high-signal | Low-Medium | Test approved remote-support workflows |
| Password-protected RAR | Windows process creation | Image, CommandLine | Encrypted archive creation can indicate staging before exfiltration | Medium-High | Correlate with file discovery, unusual parent process, and network activity |
| SDelete cleanup | Windows process creation | Image, CommandLine | Secure deletion of archives/tooling after compromise can indicate anti-forensics | Medium | Allow-list approved secure-wipe operations and administrative hosts |

## Tuning principle

Do not treat a single rule match as a confirmed compromise. Correlate with:
- user and host context;
- parent/child process lineage;
- nearby authentication events;
- network connections;
- file/registry/service changes;
- known change windows and authorized administration.

## Schema note

Backend field names differ across Splunk, Elastic, Wazuh, Sentinel, and other SIEMs. `ScriptBlockText` and process fields must be mapped to the target schema before production use.
