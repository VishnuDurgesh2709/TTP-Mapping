# Threat Investigation Report: `cobalt strike`

| Field | Value |
|---|---|
| **Generated** | 2026-06-29 17:23:03 |
| **Threat Score** | **60.2 / 100** |
| **Chain Confidence** | 0.279 |
| **Risk Category** | 🟠 **High** |
| **Verdict** | Likely Malware / RAT |
| **Tactics Detected** | 4 |
| **Kill Chain Phases** | 4 |

---
## 1. Executive Summary

4-phase attack chain detected across 4 tactics. Chain confidence: 0.28. Threat Score: 60.2/100. Verdict: Likely Malware / RAT. Confirmed TTPs: none.

## 2. Investigation Verdict

| Property | Value |
|---|---|
| **Verdict** | 🟠 Likely Malware / RAT |
| **Risk Category** | High |
| **Threat Score** | **60.2 / 100** |
| **Confirmed TTPs** | 0 |
| **Tactic Coverage** | 4 phase(s) |
| **Chain Confidence** | 0.279 |

## 3. Kill Chain Visualization

```text
  [1] Execution                 (conf=0.06)  →  T1059.001
       ↓  Kill-chain progression: Execution stage (phase 4) enabled Persistence (phase 5).
  [2] Persistence               (conf=0.32)  →  T1574.002, T1547.001
       ↓  Kill-chain progression: Persistence stage (phase 5) enabled Defense Evasion (pha
  [3] Defense Evasion           (conf=0.38)  →  T1112, T1564.004, T1127
       ↓  Kill-chain progression: Defense Evasion stage (phase 7) enabled Command and Cont
  [4] Command and Control       (conf=0.35)  →  T1071.004
```

## 4. Process Tree Execution

```text
└── C:\Windows\System32\svchost.exe
└── C:\Users\Administrator\Desktop\068af8016c36fce5cf1e1a4722c1dc0d6e02cb6ed58b61c2ba99a54d294cc274.exe
    └── C:\Users\Administrator\AppData\Roaming\winapp\057ae7005b25ebd4be0d0a3611b0cb0c5d01ba5dc47a50b1aa88a43c183bb163.exe
        └── C:\Windows\System32\svchost.exe
└── C:\Windows\System32\svchost.exe
└── C:\Windows\system32\svchost.exe
└── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Windows\System32\svchost.exe
└── C:\Windows\servicing\TrustedInstaller.exe
└── C:\Windows\System32\svchost.exe
└── C:\Windows\System32\svchost.exe
└── C:\Windows\System32\svchost.exe
└── C:\Program Files\Windows Defender\MpCmdRun.exe
    ├── C:\Windows\System32\svchost.exe
    └── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Windows\System32\svchost.exe
└── C:\Windows\sysmon64.exe
└── C:\Windows\System32\sc.exe
└── C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.14393.693_none_42ff55c9655f38bf\TiWorker.exe
└── C:\Windows\system32\taskhostw.exe
└── C:\Program Files\Windows Defender\MpUXSrv.exe
└── C:\Windows\System32\sdiagnhost.exe
    ├── C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe
    └── C:\Windows\Microsoft.NET\Framework\v4.0.30319\InstallUtil.exe
└── C:\Windows\Microsoft.NET\Framework\v4.0.30319\ngentask.exe
└── C:\Windows\Microsoft.NET\Framework64\v4.0.30319\ngentask.exe
└── C:\Program Files\Windows Defender\MsMpEng.exe
    ├── C:\Program Files\Windows Defender\MpCmdRun.exe
    ├── C:\Program Files\Windows Defender\MpCmdRun.exe
    ├── C:\Program Files\Windows Defender\MpCmdRun.exe
    ├── C:\Program Files\Windows Defender\MpCmdRun.exe
    ├── C:\Program Files\Windows Defender\MpCmdRun.exe
    └── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Windows\system32\services.exe
    ├── C:\Windows\System32\VSSVC.exe
    └── C:\Windows\servicing\TrustedInstaller.exe
└── C:\Windows\System32\CompatTelRunner.exe
└── C:\Windows\system32\cleanmgr.exe
    └── C:\Users\ADMINI~1\AppData\Local\Temp\D3499AFE-EFD0-4009-9D34-37816FE14B74\DismHost.exe
└── C:\Program Files\7-Zip\7zFM.exe
└── C:\Program Files\7-Zip\7zG.exe
└── C:\Windows\System32\rundll32.exe
└── C:\Users\Administrator\Desktop\ProcessMonitorPortable\ProcessMonitorPortable.exe
└── C:\Windows\System32\svchost.exe
└── C:\Users\Administrator\Desktop\ProcessMonitorPortable\ProcessMonitorPortable.exe
    └── C:\Users\Administrator\Desktop\ProcessMonitorPortable\App\ProcessMonitor\Procmon64.exe
└── C:\Users\Administrator\Desktop\5c40b6c237da3b27e96a16f12ecdd659371a438b1fc2f1d998bf131858f4908a.exe
    └── C:\Windows\SysWOW64\cmd.exe
        └── C:\Users\Administrator\Desktop\Documento_digital.scr
            └── C:\Users\Administrator\Desktop\Documento_digital-pdf.exe
                ├── C:\Users\ADMINI~1\AppData\Local\Temp\Documento_digital-pdf.scr
                │   ├── C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe
                │   └── C:\Windows\Microsoft.NET\Framework\v4.0.30319\MSBuild.exe
                ├── C:\Users\ADMINI~1\AppData\Local\Temp\Documento_digital--pdf.scr
                │   ├── C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe
                │   ├── C:\Users\ADMINI~1\AppData\Local\Temp\Documento_digital--pdf.scr
                │   └── C:\Users\ADMINI~1\AppData\Local\Temp\Documento_digital--pdf.scr
                │       └── C:\Users\Administrator\AppData\Local\Temp\Rem\rems.exe
                │           └── C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe
                └── C:\Users\ADMINI~1\AppData\Local\Temp\Documento_digital---pdf.scr
                    └── C:\Program Files\Internet Explorer\iexplore.exe
                        ├── C:\Program Files (x86)\Internet Explorer\iexplore.exe
                        ├── C:\Windows\System32\rundll32.exe
                        ├── C:\Windows\System32\rundll32.exe
                        └── C:\Windows\System32\rundll32.exe

```

## 5. Attack Timeline

| Timestamp | Behavior | Process | Detail |
|---|---|---|---|
| `2026-06-17 09:43:27` | **DnsQuery** | `svchost.exe` | `` |
| `2026-06-17 09:44:06` | **LdrLoadDll** | `068af8016c36fce5cf1e1a4722c1dc0d6e02cb6ed58b61c2ba99a54d294cc274.exe` | `` |
| `2026-06-17 09:44:06` | **RegSetValueEx** | `svchost.exe` | `` |
| `2026-06-17 09:44:38` | **NtCreateFile** | `068af8016c36fce5cf1e1a4722c1dc0d6e02cb6ed58b61c2ba99a54d294cc274.exe` | `` |
| `2026-06-17 09:44:43` | **LdrLoadDll** | `057ae7005b25ebd4be0d0a3611b0cb0c5d01ba5dc47a50b1aa88a43c183bb163.exe` | `` |
| `2026-06-17 09:45:14` | **LdrLoadDll** | `svchost.exe` | `` |
| `2026-06-17 09:45:14` | **NtCreateFile** | `svchost.exe` | `` |
| `2026-06-17 09:45:15` | **LdrLoadDll** | `MpCmdRun.exe` | `` |
| `2026-06-17 09:45:16` | **RegSetValueEx** | `svchost.exe` | `` |
| `2026-06-17 09:45:28` | **LdrLoadDll** | `MpCmdRun.exe` | `` |
| `2026-06-17 09:46:45` | **LdrLoadDll** | `svchost.exe` | `` |
| `2026-06-17 09:46:45` | **DnsQuery** | `svchost.exe` | `` |
| `2026-06-17 09:48:16` | **LdrLoadDll** | `svchost.exe` | `` |
| `2026-06-17 09:49:36` | **LdrLoadDll** | `TrustedInstaller.exe` | `` |
| `2026-06-17 09:49:36` | **LdrLoadDll** | `TiWorker.exe` | `` |
| `2026-06-17 09:51:16` | **LdrLoadDll** | `svchost.exe` | `` |
| `2026-06-17 09:58:19` | **LdrLoadDll** | `MpCmdRun.exe` | `` |
| `2026-06-17 09:58:19` | **NtCreateFile** | `MpCmdRun.exe` | `` |
| `2026-06-17 09:59:09` | **DnsQuery** | `svchost.exe` | `` |
| `2026-06-17 10:00:16` | **LdrLoadDll** | `svchost.exe` | `` |
| `2026-06-23 09:41:03` | **LdrLoadDll** | `VSSVC.exe` | `` |
| `2026-06-23 09:41:03` | **LdrLoadDll** | `sysmon64.exe` | `` |
| `2026-06-23 09:41:03` | **LdrLoadDll** | `sc.exe` | `` |
| `2026-06-23 09:41:22` | **LdrLoadDll** | `TrustedInstaller.exe` | `` |
| `2026-06-23 09:41:22` | **LdrLoadDll** | `TiWorker.exe` | `` |
| `2026-06-23 09:41:23` | **NtCreateFile** | `taskhostw.exe` | `` |
| `2026-06-23 09:41:24` | **LdrLoadDll** | `MpUXSrv.exe` | `` |
| `2026-06-23 09:41:24` | **NtCreateFile** | `taskhostw.exe` | `` |
| `2026-06-23 09:41:24` | **LdrLoadDll** | `sdiagnhost.exe` | `` |
| `2026-06-23 09:41:24` | **LdrLoadDll** | `ngentask.exe` | `` |

## 6. Evidence Graph Summary

| Source Node | Relation | Target Node |
|---|---|---|
| `proc:1064` | **connected** | `efault-First-Site-Name._sites.dc._msdcs.APT.LOCAL.` |
| `proc:1064` | **connected** | `net:icanhazip.com` |
| `proc:1064` | **connected** | `net:DC01.CHILD.APT.LOCAL` |
| `proc:2148` | **created_or_modified** | `0d0a3611b0cb0c5d01ba5dc47a50b1aa88a43c183bb163.exe` |
| `proc:2148` | **created** | `proc:4784` |
| `proc:4052` | **created** | `proc:2148` |
| `proc:432` | **modified** | `1e1a4722c1dc0d6e02cb6ed58b61c2ba99a54d294cc274.exe` |
| `proc:4784` | **created** | `proc:4528` |
| `proc:392` | **created_or_modified** | `file:C:\Windows\System32\Tasks\services update` |
| `proc:1180` | **created** | `proc:2656` |
| `proc:1180` | **created** | `proc:2440` |
| `proc:1180` | **created** | `proc:1172` |
| `proc:1180` | **created** | `proc:5020` |
| `proc:2660` | **connected** | `net:icanhazip.com` |
| `proc:4884` | **created** | `proc:2660` |
| `proc:1172` | **created** | `proc:3992` |
| `proc:1172` | **created** | `proc:3728` |
| `proc:668` | **created** | `proc:5044` |
| `proc:884` | **created** | `proc:2148` |
| `proc:4888` | **created** | `proc:3096` |
| `proc:388` | **created** | `proc:4140` |
| `proc:4752` | **created** | `proc:3428` |
| `proc:3728` | **created_or_modified** | `IC~2\NETWOR~1\AppData\Local\Temp\mpam-20009ac6.exe` |
| `proc:3728` | **created_or_modified** | `IC~2\NETWOR~1\AppData\Local\Temp\mpam-693debde.exe` |
| `proc:4904` | **created** | `proc:4244` |
| `proc:644` | **created** | `proc:4308` |
| `proc:644` | **created** | `proc:4288` |
| `proc:644` | **modified** | `\System\CurrentControlSet\Services\WinDefend\Start` |
| `proc:644` | **configured** | `svc:Start` |
| `proc:664` | **created** | `proc:4584` |
| `proc:664` | **created** | `proc:4496` |
| `proc:864` | **created** | `proc:4776` |
| `proc:864` | **created** | `proc:4544` |
| `proc:864` | **created** | `proc:5212` |
| `proc:864` | **created** | `proc:5376` |
| `proc:4796` | **created_or_modified** | `120d79c-48a4-44d0-b9de-fd42db81f54d\CL_Utility.ps1` |
| `proc:4796` | **created_or_modified** | `20d79c-48a4-44d0-b9de-fd42db81f54d\DiagPackage.dll` |
| `proc:4796` | **created_or_modified** | `d0-b9de-fd42db81f54d\RS_AdminDiagnosticHistory.ps1` |
| `proc:4796` | **created_or_modified** | `48a4-44d0-b9de-fd42db81f54d\RS_MachineWERQueue.ps1` |
| `proc:4796` | **created_or_modified** | `-48a4-44d0-b9de-fd42db81f54d\RS_SyncSystemTime.ps1` |

> Total graph edges: 40

## 7. Kill Chain Phases — Detailed

### Phase 1: Execution

| TTP | Technique | Confidence | Tier | Severity | Rules | Indicators |
|---|---|---|---|---|---|---|
| **T1059.001** | PowerShell | 0.057 | ⚪ weak | 🟠 high | `tree:powershell_execution` | `c:\users\admini~1\appdata\local\temp\documento_digital--pdf.scr->c:\windows\syswow64\windowspowershell\v1.0\powershell.exe, c:\users\admini~1\appdata\local\temp\documento.scr->c:\windows\syswow64\windowspowershell\v1.0\powershell.exe, c:\users\admini~1\appdata\local\temp\documento_digital-pdf.scr->c:\windows\syswow64\windowspowershell\v1.0\powershell.exe, c:\windows\syswow64\windowspowershell\v1.0\powershell.exe, c:\users\administrator\appdata\local\temp\rem\rems.exe->c:\windows\syswow64\windowspowershell\v1.0\powershell.exe` |

> **→ Transition:** Kill-chain progression: Execution stage (phase 4) enabled Persistence (phase 5). Techniques T1059.001 created conditions for T1574.002, T1547.001.

### Phase 2: Persistence

| TTP | Technique | Confidence | Tier | Severity | Rules | Indicators |
|---|---|---|---|---|---|---|
| **T1574.002** | DLL Side-Loading | 0.273 | ⚪ weak | 🟡 medium | `CAR-2020-11-003` | `LdrLoadDll` |
| **T1547.001** | Registry Run Keys / Startup Folder | 0.255 | ⚪ weak | 🟡 medium | `sigma:registry_run_key` | `PersistenceRegistry` |

> **→ Transition:** Kill-chain progression: Persistence stage (phase 5) enabled Defense Evasion (phase 7). Techniques T1574.002, T1547.001 created conditions for T1112, T1564.004, T1127.

### Phase 3: Defense Evasion

| TTP | Technique | Confidence | Tier | Severity | Rules | Indicators |
|---|---|---|---|---|---|---|
| **T1112** | Modify Registry | 0.333 | ⚪ weak | 🟡 medium | `CAR-2019-03-003` | `PersistenceRegistry, RegSetValueEx` |
| **T1564.004** | NTFS File Attributes | 0.305 | ⚪ weak | 🟠 high | `CAR-2020-08-001` | `NtCreateFile` |
| **T1127** | Trusted Developer Utilities Proxy Execution | 0.048 | ⚪ weak | 🟠 high | `tree:msbuild_proxy_execution` | `c:\users\admini~1\appdata\local\temp\documento_digital-pdf.scr->c:\windows\microsoft.net\framework\v4.0.30319\msbuild.exe, c:\windows\microsoft.net\framework\v4.0.30319\msbuild.exe` |

> **→ Transition:** Kill-chain progression: Defense Evasion stage (phase 7) enabled Command and Control (phase 12). Techniques T1112, T1564.004, T1127 created conditions for T1071.004.

### Phase 4: Command and Control

| TTP | Technique | Confidence | Tier | Severity | Rules | Indicators |
|---|---|---|---|---|---|---|
| **T1071.004** | DNS | 0.305 | ⚪ weak | 🟠 high | `CAR-2019-11-001` | `DnsQuery` |

## 8. Evidence Correlation & Confidence Explanation

### T1112 — Modify Registry (Defense Evasion)
**Confidence:** `0.333` | **Tier:** ⚪ weak

**Evidence Fusion:** `PersistenceRegistry`, `RegSetValueEx`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.85): +0.15
- Indicator Quality (solid evidence): +0.10
- Domain Evidence (host-centric): +0.08
- Sequence Context (prereqs confirmed: ['Execution']): +0.06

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

### T1547.001 — Registry Run Keys / Startup Folder (Persistence)
**Confidence:** `0.255` | **Tier:** ⚪ weak

**Evidence Fusion:** `PersistenceRegistry`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.75): +0.14
- Indicator Quality (low significance evidence): +0.04
- Domain Evidence (host-centric): +0.08
- Sequence Context (prereqs confirmed: ['Execution']): +0.06

### T1059.001 — PowerShell (Execution)
**Confidence:** `0.057` | **Tier:** ⚪ weak

**Evidence Fusion:** `c:\users\admini~1\appdata\local\temp\documento_digital--pdf.scr->c:\windows\syswow64\windowspowershell\v1.0\powershell.exe`, `c:\users\admini~1\appdata\local\temp\documento.scr->c:\windows\syswow64\windowspowershell\v1.0\powershell.exe`, `c:\users\admini~1\appdata\local\temp\documento_digital-pdf.scr->c:\windows\syswow64\windowspowershell\v1.0\powershell.exe`, `c:\windows\syswow64\windowspowershell\v1.0\powershell.exe`, `c:\users\administrator\appdata\local\temp\rem\rems.exe->c:\windows\syswow64\windowspowershell\v1.0\powershell.exe`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.50): +0.09
- Indicator Quality (solid evidence): +0.10
- Penalty — indicators unclassified (no host or network tag): -0.08
- Severity Multiplier (high × 1.15): +0.01

### T1127 — Trusted Developer Utilities Proxy Execution (Defense Evasion)
**Confidence:** `0.048` | **Tier:** ⚪ weak

**Evidence Fusion:** `c:\users\admini~1\appdata\local\temp\documento_digital-pdf.scr->c:\windows\microsoft.net\framework\v4.0.30319\msbuild.exe`, `c:\windows\microsoft.net\framework\v4.0.30319\msbuild.exe`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.50): +0.09
- Indicator Quality (low significance evidence): +0.04
- Penalty — indicators unclassified (no host or network tag): -0.08
- Severity Multiplier (high × 1.15): -0.00
- Sequence Context (prereqs confirmed: ['Execution']): +0.06

## 9. Rule Trace

| Engine | Rule ID | Technique |
|---|---|---|
| `PROCESS_TREE` | `tree:powershell_execution` | PowerShell |
| `PROCESS_TREE` | `tree:msbuild_proxy_execution` | Trusted Developer Utilities Proxy Execution |
| `CAR` | `CAR-2019-11-001` | DNS |
| `CAR` | `CAR-2020-08-001` | NTFS File Attributes |
| `CAR` | `CAR-2019-03-003` | Modify Registry |
| `SIGMA` | `sigma:registry_run_key` | Registry Run Keys / Startup Folder |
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
| **Behavior Indicator** | `c:\users\admini~1\appdata\local\temp\documento_digital--pdf.scr->c:\windows\syswow64\windowspowershell\v1.0\powershell.exe` |
| **Behavior Indicator** | `c:\users\admini~1\appdata\local\temp\documento.scr->c:\windows\syswow64\windowspowershell\v1.0\powershell.exe` |
| **Behavior Indicator** | `c:\users\admini~1\appdata\local\temp\documento_digital-pdf.scr->c:\windows\syswow64\windowspowershell\v1.0\powershell.exe` |
| **Behavior Indicator** | `c:\windows\syswow64\windowspowershell\v1.0\powershell.exe` |
| **Behavior Indicator** | `c:\users\administrator\appdata\local\temp\rem\rems.exe->c:\windows\syswow64\windowspowershell\v1.0\powershell.exe` |
| **Behavior Indicator** | `c:\users\admini~1\appdata\local\temp\documento_digital-pdf.scr->c:\windows\microsoft.net\framework\v4.0.30319\msbuild.exe` |
| **Behavior Indicator** | `c:\windows\microsoft.net\framework\v4.0.30319\msbuild.exe` |
| **Behavior Indicator** | `DnsQuery` |
| **Behavior Indicator** | `NtCreateFile` |
| **Behavior Indicator** | `PersistenceRegistry` |
| **Behavior Indicator** | `RegSetValueEx` |
| **Behavior Indicator** | `LdrLoadDll` |

---
## Appendix

- **Sample:** `cobalt strike`
- **Threat Score:** 60.2 / 100
- **Verdict:** 🟠 Likely Malware / RAT
