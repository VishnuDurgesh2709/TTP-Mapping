# Threat Investigation Report: `MagicRatLogs`

| Field | Value |
|---|---|
| **Generated** | 2026-06-29 17:23:03 |
| **Threat Score** | **59.4 / 100** |
| **Chain Confidence** | 0.324 |
| **Risk Category** | 🟠 **High** |
| **Verdict** | Likely Malware / RAT |
| **Tactics Detected** | 4 |
| **Kill Chain Phases** | 4 |

---
## 1. Executive Summary

4-phase attack chain detected across 4 tactics. Chain confidence: 0.32. Threat Score: 59.4/100. Verdict: Likely Malware / RAT. Confirmed TTPs: none.

## 2. Investigation Verdict

| Property | Value |
|---|---|
| **Verdict** | 🟠 Likely Malware / RAT |
| **Risk Category** | High |
| **Threat Score** | **59.4 / 100** |
| **Confirmed TTPs** | 0 |
| **Tactic Coverage** | 4 phase(s) |
| **Chain Confidence** | 0.324 |

## 3. Kill Chain Visualization

```text
  [1] Execution                 (conf=0.26)  →  T1059.001, T1559.001, T1053
       ↓  Kill-chain progression: Execution stage (phase 4) enabled Persistence (phase 5).
  [2] Persistence               (conf=0.32)  →  T1574.002
       ↓  Kill-chain progression: Persistence stage (phase 5) enabled Defense Evasion (pha
  [3] Defense Evasion           (conf=0.35)  →  T1564.004
       ↓  Kill-chain progression: Defense Evasion stage (phase 7) enabled Command and Cont
  [4] Command and Control       (conf=0.35)  →  T1071.004, T1105
```

## 4. Process Tree Execution

```text
└── System
└── C:\Windows\sysmon64.exe
└── C:\Program Files\Velociraptor\Velociraptor.exe
    ├── C:\Windows\sysmon64.exe
    │   └── C:\Windows\System32\conhost.exe
    ├── C:\Windows\sysmon64.exe
    │   └── C:\Windows\System32\conhost.exe
    ├── C:\Windows\sysmon64.exe
    │   └── C:\Windows\System32\conhost.exe
    └── C:\Windows\System32\sc.exe
└── C:\Windows\system32\svchost.exe
└── C:\Windows\System32\wbem\WmiPrvSE.exe
└── C:\Windows\System32\VSSVC.exe
└── C:\Windows\System32\svchost.exe
└── C:\Windows\system32\svchost.exe
└── C:\Windows\sysmon64.exe
└── C:\Windows\System32\wbem\unsecapp.exe
└── C:\Windows\ADWS\Microsoft.ActiveDirectory.WebServices.exe
└── C:\Windows\system32\dns.exe
└── C:\Windows\System32\cmd.exe
    └── C:\Windows\System32\nslookup.exe
└── C:\Windows\system32\lsass.exe
└── C:\Windows\system32\DFSRs.exe
└── C:\Windows\System32\svchost.exe
└── C:\Program Files\Windows Defender\MpCmdRun.exe
    └── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Windows\system32\svchost.exe
└── C:\Windows\System32\LogonUI.exe
└── C:\Windows\System32\LockAppHost.exe
└── C:\Windows\Explorer.EXE
    ├── C:\Program Files\7-Zip\7zG.exe
    ├── C:\Users\Administrator\Desktop\ProcessMonitorPortable\ProcessMonitorPortable.exe
    │   └── C:\Users\Administrator\Desktop\ProcessMonitorPortable\App\ProcessMonitor\Procmon64.exe
    ├── C:\Program Files\7-Zip\7zG.exe
    ├── C:\Program Files\7-Zip\7zG.exe
    ├── C:\Program Files\7-Zip\7zG.exe
    ├── C:\Windows\System32\wscript.exe
    │   ├── C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
    │   │   └── C:\Windows\System32\certutil.exe
    │   └── C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
    ├── C:\Windows\System32\wscript.exe
    ├── C:\Program Files\Internet Explorer\iexplore.exe
    └── C:\Users\Administrator\Desktop\f6827dc5af661fbb4bf64bc625c78283ef836c6985bb2bfb836bd0c8d5397332.exe
└── C:\Windows\System32\svchost.exe
└── C:\Program Files\Velociraptor\Velociraptor.exe
    ├── C:\Windows\sysmon64.exe
    └── C:\Windows\System32\sc.exe
└── C:\Windows\System32\lsass.exe
└── C:\Windows\SysWOW64\dllhost.exe
└── C:\Windows\system32\compattelrunner.exe
└── C:\Windows\System32\slui.exe
└── C:\Windows\System32\slui.exe
└── C:\Windows\System32\dfsrs.exe
└── C:\Windows\System32\InstallAgent.exe
└── C:\Windows\System32\WerFault.exe
└── C:\Windows\System32\svchost.exe
└── C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.14393.693_none_42ff55c9655f38bf\TiWorker.exe
└── C:\Windows\system32\taskhostw.exe
    └── C:\Windows\System32\bcdedit.exe
└── C:\Windows\Microsoft.NET\Framework64\v4.0.30319\ngentask.exe
└── C:\Windows\Microsoft.NET\Framework\v4.0.30319\ngentask.exe
    ├── C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
    ├── C:\Windows\System32\tasklist.exe
    ├── C:\Windows\System32\ipconfig.exe
    ├── C:\Windows\System32\net.exe
    │   └── C:\Windows\System32\net1.exe
    ├── C:\Windows\System32\NETSTAT.EXE
    └── C:\Windows\System32\systeminfo.exe
└── C:\Windows\System32\sdiagnhost.exe
└── C:\Program Files\Windows Defender\MpUXSrv.exe
└── C:\Program Files\Windows Defender\MsMpEng.exe
    ├── C:\Program Files\Windows Defender\MpCmdRun.exe
    ├── C:\Program Files\Windows Defender\MpCmdRun.exe
    │   └── C:\Program Files\Windows Defender\MpCmdRun.exe
    ├── C:\Program Files\Windows Defender\MpCmdRun.exe
    │   └── C:\Program Files\Windows Defender\MpCmdRun.exe
    │       └── C:\Windows\System32\cmd.exe
    │           ├── C:\Windows\System32\chcp.com
    │           └── C:\Windows\System32\cmd.exe
    │               ├── C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
    │               ├── C:\Windows\System32\tasklist.exe
    │               ├── C:\Windows\System32\ipconfig.exe
    │               └── C:\Windows\System32\net.exe
    ├── C:\Program Files\Windows Defender\MpCmdRun.exe
    ├── C:\Program Files\Windows Defender\MpCmdRun.exe
    ├── C:\Program Files\Windows Defender\MpCmdRun.exe
    ├── C:\Program Files\Windows Defender\MpCmdRun.exe
    ├── C:\Program Files\Windows Defender\MpCmdRun.exe
    ├── C:\Program Files\Windows Defender\MpCmdRun.exe
    └── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Windows\system32\services.exe
    ├── C:\Windows\System32\VSSVC.exe
    ├── C:\Windows\servicing\TrustedInstaller.exe
    └── C:\Windows\System32\cmd.exe
        └── C:\Windows\System32\rundll32.exe
            ├── C:\Windows\System32\cmd.exe
            │   ├── C:\Windows\System32\chcp.com
            │   └── C:\Windows\System32\cmd.exe
            │       ├── C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
            │       ├── C:\Windows\System32\tasklist.exe
            │       ├── C:\Windows\System32\ipconfig.exe
            │       ├── C:\Windows\System32\ROUTE.EXE
            │       ├── C:\Windows\System32\net.exe
            │       │   ├── C:\Windows\System32\net1.exe
            │       │   └── C:\Windows\System32\chcp.com
            │       ├── C:\Windows\System32\NETSTAT.EXE
            │       │   └── C:\Windows\System32\net1.exe
            │       └── C:\Windows\System32\systeminfo.exe
            └── C:\Windows\System32\cmd.exe
                ├── C:\Windows\System32\chcp.com
                └── C:\Windows\System32\cmd.exe
                    ├── C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
                    ├── C:\Windows\System32\tasklist.exe
                    ├── C:\Windows\System32\NETSTAT.EXE
                    └── C:\Windows\System32\systeminfo.exe
└── C:\Windows\system32\CompatTelRunner.exe
└── C:\Windows\system32\cleanmgr.exe
    └── C:\Users\ADMINI~1\AppData\Local\Temp\0E8908B0-802B-4DAE-9A66-0F0D0F2811BF\DismHost.exe
└── C:\Windows\System32\OpenWith.exe
    └── C:\Program Files\Internet Explorer\iexplore.exe
        ├── C:\Program Files (x86)\Internet Explorer\iexplore.exe
        ├── C:\Windows\System32\rundll32.exe
        │   └── C:\Windows\System32\schtasks.exe
        ├── C:\Windows\System32\rundll32.exe
        └── C:\Windows\System32\rundll32.exe
└── C:\Windows\System32\OpenWith.exe
└── C:\Windows\System32\OpenWith.exe
    └── C:\Program Files\Internet Explorer\iexplore.exe
└── C:\Windows\System32\dfssvc.exe
└── C:\Windows\system32\svchost.exe

```

## 5. Attack Timeline

| Timestamp | Behavior | Process | Detail |
|---|---|---|---|
| `2026-05-27 10:44:25` | **DnsQuery** | `Velociraptor.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateFile** | `System` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `sysmon64.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `Velociraptor.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `svchost.exe` | `` |
| `2026-05-27 10:44:25` | **LdrLoadDll** | `WmiPrvSE.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `wmiprvse.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `sysmon64.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `wmiprvse.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `sysmon64.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `Velociraptor.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `svchost.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `sysmon64.exe` | `` |
| `2026-05-27 10:44:25` | **LdrLoadDll** | `VSSVC.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `sysmon64.exe` | `` |
| `2026-05-27 10:44:25` | **LdrLoadDll** | `svchost.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `sysmon64.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `Velociraptor.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `sysmon64.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateFile** | `Velociraptor.exe` | `` |
| `2026-05-27 10:44:25` | **CreateNamedPipe** | `Velociraptor.exe` | `` |
| `2026-05-27 10:44:25` | **LdrLoadDll** | `sysmon64.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `sysmon64.exe` | `` |
| `2026-05-27 10:44:25` | **LdrLoadDll** | `conhost.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `sysmon64.exe` | `` |
| `2026-05-27 10:44:25` | **CreateNamedPipe** | `Velociraptor.exe` | `` |
| `2026-05-27 10:44:25` | **LdrLoadDll** | `sysmon64.exe` | `` |
| `2026-05-27 10:44:25` | **LdrLoadDll** | `conhost.exe` | `` |
| `2026-05-27 10:44:25` | **NtCreateKey** | `sysmon64.exe` | `` |
| `2026-05-27 10:44:25` | **CreateNamedPipe** | `Velociraptor.exe` | `` |

## 6. Evidence Graph Summary

| Source Node | Relation | Target Node |
|---|---|---|
| `proc:4` | **created_or_modified** | `stem32\LogFiles\WMI\RtBackup\EtwRTVelociraptor.etl` |
| `proc:4696` | **modified** | `rsion\WinTrust\Trust Providers\Software Publishing` |
| `proc:4696` | **modified** | `T\Software\Microsoft\SystemCertificates\Disallowed` |
| `proc:4696` | **modified** | `crosoft\SystemCertificates\Disallowed\Certificates` |
| `proc:4696` | **modified** | `tware\Microsoft\SystemCertificates\Disallowed\CRLs` |
| `proc:4696` | **modified** | `tware\Microsoft\SystemCertificates\Disallowed\CTLs` |
| `proc:4696` | **modified** | `e\Policies\Microsoft\SystemCertificates\Disallowed` |
| `proc:4696` | **modified** | `icies\Microsoft\SystemCertificates\Disallowed\CRLs` |
| `proc:4696` | **modified** | `icies\Microsoft\SystemCertificates\Disallowed\CTLs` |
| `proc:4696` | **modified** | `M\SOFTWARE\Microsoft\SystemCertificates\Disallowed` |
| `proc:4696` | **modified** | `TWARE\Microsoft\SystemCertificates\Disallowed\CRLs` |
| `proc:4696` | **modified** | `TWARE\Microsoft\SystemCertificates\Disallowed\CTLs` |
| `proc:4696` | **modified** | `E\Policies\Microsoft\SystemCertificates\Disallowed` |
| `proc:4696` | **modified** | `FTWARE\Microsoft\EnterpriseCertificates\Disallowed` |
| `proc:4696` | **modified** | `oft\EnterpriseCertificates\Disallowed\Certificates` |
| `proc:4696` | **modified** | `E\Microsoft\EnterpriseCertificates\Disallowed\CRLs` |
| `proc:4696` | **modified** | `E\Microsoft\EnterpriseCertificates\Disallowed\CTLs` |
| `proc:4696` | **modified** | `rrentControlSet\Services\SysmonDrv\Parameters\Stop` |
| `proc:3992` | **modified** | `reg:HKLM\SOFTWARE\Microsoft\Wbem\CIMOM` |
| `proc:3992` | **created_or_modified** | `le:C:\Program Files\Velociraptor\Tools\tmp71793240` |
| `proc:3992` | **created** | `pipe:<Anonymous Pipe>` |
| `proc:3992` | **created** | `proc:4908` |
| `proc:3992` | **created** | `proc:5124` |
| `proc:3992` | **created** | `proc:5364` |
| `proc:3992` | **connected** | `net:WIN-AREA23PG7FQ` |
| `proc:3992` | **connected** | `net:187.34.169.192.in-addr.arpa.` |
| `proc:3992` | **created** | `proc:2548` |
| `proc:380` | **modified** | `reg:HKCR` |
| `proc:380` | **connected** | `net:WIN-AREA23PG7FQ.CHILD.APT.LOCAL` |
| `proc:6092` | **modified** | `reg:HKLM\SOFTWARE` |
| `proc:6092` | **modified** | `reg:HKLM\SOFTWARE\Microsoft` |
| `proc:6092` | **modified** | `reg:HKLM\SOFTWARE\Microsoft\Wbem` |
| `proc:6092` | **modified** | `reg:HKCR` |
| `proc:860` | **created** | `proc:6092` |
| `proc:860` | **created** | `proc:5008` |
| `proc:860` | **created** | `proc:3180` |
| `proc:640` | **created** | `proc:3532` |
| `proc:640` | **created** | `proc:1176` |
| `proc:640` | **created** | `proc:2216` |
| `proc:4908` | **created** | `proc:5244` |

> Total graph edges: 40

## 7. Kill Chain Phases — Detailed

### Phase 1: Execution

| TTP | Technique | Confidence | Tier | Severity | Rules | Indicators |
|---|---|---|---|---|---|---|
| **T1059.001** | PowerShell | 0.264 | ⚪ weak | 🟠 high | `tree:powershell_execution, tree:wscript_spawns_powershell` | `c:\windows\system32\wscript.exe->c:\windows\system32\windowspowershell\v1.0\powershell.exe, c:\windows\system32\windowspowershell\v1.0\powershell.exe, c:\windows\system32\cmd.exe->c:\windows\system32\windowspowershell\v1.0\powershell.exe` |
| **T1559.001** | Component Object Model | 0.195 | ⚪ weak | 🟡 medium | `sigma:named_pipe` | `CreateNamedPipe` |
| **T1053** | Scheduled Task/Job | 0.020 | ⚪ weak | 🟡 medium | `tree:schtasks_execution` | `c:\windows\system32\cmd.exe->c:\windows\system32\schtasks.exe` |

> **→ Transition:** Kill-chain progression: Execution stage (phase 4) enabled Persistence (phase 5). Techniques T1059.001, T1559.001, T1053 created conditions for T1574.002.

### Phase 2: Persistence

| TTP | Technique | Confidence | Tier | Severity | Rules | Indicators |
|---|---|---|---|---|---|---|
| **T1574.002** | DLL Side-Loading | 0.273 | ⚪ weak | 🟡 medium | `CAR-2020-11-003` | `LdrLoadDll` |

> **→ Transition:** Kill-chain progression: Persistence stage (phase 5) enabled Defense Evasion (phase 7). Techniques T1574.002 created conditions for T1564.004.

### Phase 3: Defense Evasion

| TTP | Technique | Confidence | Tier | Severity | Rules | Indicators |
|---|---|---|---|---|---|---|
| **T1564.004** | NTFS File Attributes | 0.305 | ⚪ weak | 🟠 high | `CAR-2020-08-001` | `NtCreateFile` |

> **→ Transition:** Kill-chain progression: Defense Evasion stage (phase 7) enabled Command and Control (phase 12). Techniques T1564.004 created conditions for T1071.004, T1105.

### Phase 4: Command and Control

| TTP | Technique | Confidence | Tier | Severity | Rules | Indicators |
|---|---|---|---|---|---|---|
| **T1071.004** | DNS | 0.305 | ⚪ weak | 🟠 high | `CAR-2019-11-001` | `DnsQuery` |
| **T1105** | Ingress Tool Transfer | 0.048 | ⚪ weak | 🟠 high | `tree:certutil_execution` | `c:\windows\system32\windowspowershell\v1.0\powershell.exe->c:\windows\system32\certutil.exe` |

## 8. Evidence Correlation & Confidence Explanation

### T1071.004 — DNS (Command and Control)
**Confidence:** `0.305` | **Tier:** ⚪ weak

**Evidence Fusion:** `DnsQuery`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.85): +0.15
- Indicator Quality (low significance evidence): +0.04
- Domain Evidence (network-centric): +0.08
- Severity Multiplier (high × 1.15): +0.03
- Sequence Context (prereqs confirmed: ['Execution']): +0.06

### T1564.004 — NTFS File Attributes (Defense Evasion)
**Confidence:** `0.305` | **Tier:** ⚪ weak

**Evidence Fusion:** `NtCreateFile`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.85): +0.15
- Indicator Quality (low significance evidence): +0.04
- Domain Evidence (host-centric): +0.08
- Severity Multiplier (high × 1.15): +0.03
- Sequence Context (prereqs confirmed: ['Execution']): +0.06

### T1574.002 — DLL Side-Loading (Persistence)
**Confidence:** `0.273` | **Tier:** ⚪ weak

**Evidence Fusion:** `LdrLoadDll`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.85): +0.15
- Indicator Quality (low significance evidence): +0.04
- Domain Evidence (host-centric): +0.08
- Sequence Context (prereqs confirmed: ['Execution']): +0.06

### T1059.001 — PowerShell (Execution)
**Confidence:** `0.264` | **Tier:** ⚪ weak

**Evidence Fusion:** `c:\windows\system32\wscript.exe->c:\windows\system32\windowspowershell\v1.0\powershell.exe`, `c:\windows\system32\windowspowershell\v1.0\powershell.exe`, `c:\windows\system32\cmd.exe->c:\windows\system32\windowspowershell\v1.0\powershell.exe`

**Confidence Breakdown:**
- Rule Count (2 rules — moderate): +0.12
- Analytic Quality (avg engine trust 0.50): +0.09
- Indicator Quality (solid evidence): +0.10
- Penalty — indicators unclassified (no host or network tag): -0.08
- Severity Multiplier (high × 1.15): +0.03

### T1559.001 — Component Object Model (Execution)
**Confidence:** `0.195` | **Tier:** ⚪ weak

**Evidence Fusion:** `CreateNamedPipe`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.75): +0.14
- Indicator Quality (low significance evidence): +0.04
- Domain Evidence (host-centric): +0.08

### T1105 — Ingress Tool Transfer (Command and Control)
**Confidence:** `0.048` | **Tier:** ⚪ weak

**Evidence Fusion:** `c:\windows\system32\windowspowershell\v1.0\powershell.exe->c:\windows\system32\certutil.exe`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.50): +0.09
- Indicator Quality (low significance evidence): +0.04
- Penalty — indicators unclassified (no host or network tag): -0.08
- Severity Multiplier (high × 1.15): -0.00
- Sequence Context (prereqs confirmed: ['Execution']): +0.06

### T1053 — Scheduled Task/Job (Execution)
**Confidence:** `0.020` | **Tier:** ⚪ weak

**Evidence Fusion:** `c:\windows\system32\cmd.exe->c:\windows\system32\schtasks.exe`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.50): +0.09
- Indicator Quality (low significance evidence): +0.04
- Penalty — indicators unclassified (no host or network tag): -0.08

## 9. Rule Trace

| Engine | Rule ID | Technique |
|---|---|---|
| `PROCESS_TREE` | `tree:schtasks_execution` | Scheduled Task/Job |
| `PROCESS_TREE` | `tree:powershell_execution` | PowerShell |
| `PROCESS_TREE` | `tree:wscript_spawns_powershell` | PowerShell |
| `PROCESS_TREE` | `tree:certutil_execution` | Ingress Tool Transfer |
| `CAR` | `CAR-2019-11-001` | DNS |
| `CAR` | `CAR-2020-08-001` | NTFS File Attributes |
| `SIGMA` | `sigma:named_pipe` | Component Object Model |
| `CAR` | `CAR-2020-11-003` | DLL Side-Loading |

## 10. ATT&CK Tactics Summary

| # | Tactic | Kill-Chain Phase |
|---|---|---|
| 4 | **Execution** | Phase 4 |
| 5 | **Persistence** | Phase 5 |
| 7 | **Defense Evasion** | Phase 7 |
| 12 | **Command and Control** | Phase 12 |

## 11. Indicators of Compromise (IOC Table)

| Type | Value |
|---|---|
| **Behavior Indicator** | `c:\windows\system32\cmd.exe->c:\windows\system32\schtasks.exe` |
| **Behavior Indicator** | `c:\windows\system32\wscript.exe->c:\windows\system32\windowspowershell\v1.0\powershell.exe` |
| **Behavior Indicator** | `c:\windows\system32\windowspowershell\v1.0\powershell.exe` |
| **Behavior Indicator** | `c:\windows\system32\cmd.exe->c:\windows\system32\windowspowershell\v1.0\powershell.exe` |
| **Behavior Indicator** | `c:\windows\system32\windowspowershell\v1.0\powershell.exe->c:\windows\system32\certutil.exe` |
| **Behavior Indicator** | `DnsQuery` |
| **Behavior Indicator** | `NtCreateFile` |
| **Behavior Indicator** | `CreateNamedPipe` |
| **Behavior Indicator** | `LdrLoadDll` |

---
## Appendix

- **Sample:** `MagicRatLogs`
- **Threat Score:** 59.4 / 100
- **Verdict:** 🟠 Likely Malware / RAT
