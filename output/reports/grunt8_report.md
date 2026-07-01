# Threat Investigation Report: `grunt8`

| Field | Value |
|---|---|
| **Generated** | 2026-06-29 17:23:03 |
| **Threat Score** | **45.2 / 100** |
| **Chain Confidence** | 0.224 |
| **Risk Category** | 🟡 **Medium** |
| **Verdict** | Suspicious Activity — Investigate |
| **Tactics Detected** | 3 |
| **Kill Chain Phases** | 3 |

---
## 1. Executive Summary

3-phase attack chain detected across 3 tactics. Chain confidence: 0.22. Threat Score: 45.2/100. Verdict: Suspicious Activity — Investigate. Confirmed TTPs: none.

## 2. Investigation Verdict

| Property | Value |
|---|---|
| **Verdict** | 🟡 Suspicious Activity — Investigate |
| **Risk Category** | Medium |
| **Threat Score** | **45.2 / 100** |
| **Confirmed TTPs** | 0 |
| **Tactic Coverage** | 3 phase(s) |
| **Chain Confidence** | 0.224 |

## 3. Kill Chain Visualization

```text
  [1] Persistence               (conf=0.19)  →  T1574.002, T1547.001
       ↓  Kill-chain progression: Persistence stage (phase 5) enabled Defense Evasion (pha
  [2] Defense Evasion           (conf=0.25)  →  T1112, T1564.004
       ↓  Kill-chain progression: Defense Evasion stage (phase 7) enabled Command and Cont
  [3] Command and Control       (conf=0.23)  →  T1071.004
```

## 4. Process Tree Execution

```text
└── C:\Windows\sysmon64.exe
└── C:\Windows\System32\sc.exe
└── C:\Windows\System32\taskhostw.exe
└── C:\Windows\Explorer.EXE
    └── C:\Users\SampleM\Desktop\69609e89b04d8d27dc47bda2971376cfd760abb40ffe325f00d0cf3303be8906.exe
└── C:\Windows\System32\wevtutil.exe
└── C:\Windows\System32\wermgr.exe
└── C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe
    └── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe
└── C:\Windows\System32\taskhostw.exe
└── C:\Windows\System32\sc.exe
└── C:\Windows\System32\sc.exe
└── C:\Windows\System32\DeviceCensus.exe
└── C:\Windows\System32\wsqmcons.exe
└── C:\Windows\System32\rundll32.exe
└── C:\Windows\System32\UsoClient.exe
└── C:\Users\SampleM\AppData\Local\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe
└── C:\Windows\System32\MoUsoCoreWorker.exe
└── C:\Windows\System32\svchost.exe
└── C:\Windows\System32\svchost.exe
└── C:\Windows\System32\smartscreen.exe
└── C:\Windows\system32\svchost.exe
└── C:\Program Files\Windows Defender\MpCmdRun.exe
    └── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Program Files\Windows Defender\MpCmdRun.exe
    └── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Users\SampleM\AppData\Local\Microsoft\OneDrive\19.043.0304.0013\FileCoAuth.exe
└── C:\Windows\System32\taskhostw.exe
└── C:\Windows\System32\svchost.exe
└── C:\Windows\System32\MoUsoCoreWorker.exe
└── C:\Windows\System32\provtool.exe
└── C:\Windows\System32\taskhostw.exe
└── C:\Windows\System32\Speech_OneCore\common\SpeechModelDownload.exe
└── C:\Windows\System32\taskhostw.exe
└── C:\Windows\servicing\TrustedInstaller.exe
└── C:\Windows\System32\rundll32.exe
    └── C:\Windows\System32\WinSAT.exe
└── C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.19041.2905_none_7dd39c4c7cb9dfa0\TiWorker.exe
    └── C:\Windows\System32\wermgr.exe
└── C:\Windows\System32\consent.exe
└── C:\Windows\System32\fodhelper.exe
└── C:\Windows\System32\WinBioPlugIns\FaceFodUninstaller.exe
└── C:\Windows\System32\taskhostw.exe
    ├── C:\Windows\Microsoft.NET\Framework\v4.0.30319\ngentask.exe
    └── C:\Windows\Microsoft.NET\Framework64\v4.0.30319\ngentask.exe
└── C:\Windows\System32\rundll32.exe
└── C:\Windows\System32\tzsync.exe
└── C:\Windows\System32\SecureBootEncodeUEFI.exe
└── C:\Windows\System32\taskhostw.exe
└── C:\Windows\System32\rundll32.exe
└── C:\Windows\System32\lpremove.exe
└── C:\Windows\System32\UsoClient.exe
└── C:\Windows\System32\rundll32.exe
└── C:\Windows\System32\taskhostw.exe
└── C:\Windows\System32\Defrag.exe
└── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Windows\System32\sc.exe
└── C:\Windows\System32\rundll32.exe
└── C:\Windows\System32\dmclient.exe
└── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Windows\System32\cleanmgr.exe
    └── C:\Users\SampleM\AppData\Local\Temp\B3D849BA-8950-4EEE-8468-D42BF8F17B9E\DismHost.exe
└── C:\Windows\System32\DiskSnapshot.exe
└── C:\Program Files\Windows Defender\MpCmdRun.exe
└── C:\Windows\System32\dstokenclean.exe
└── C:\Windows\System32\sdiagnhost.exe
└── C:\Windows\System32\Defrag.exe
└── C:\Windows\System32\svchost.exe
└── C:\Windows\System32\svchost.exe
└── C:\Windows\System32\taskhostw.exe
└── C:\Windows\System32\DeviceCensus.exe
└── C:\Windows\System32\svchost.exe
└── C:\Users\SampleM\AppData\Local\Microsoft\OneDrive\19.043.0304.0013\FileCoAuth.exe
└── C:\Windows\System32\svchost.exe
└── C:\Windows\System32\LocationNotificationWindows.exe
└── C:\Program Files (x86)\Microsoft\EdgeWebView\Application\148.0.3967.83\msedgewebview2.exe
└── C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe
└── C:\Windows\System32\CompatTelRunner.exe
└── C:\Windows\servicing\TrustedInstaller.exe
└── C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.19041.2905_none_7dd39c4c7cb9dfa0\TiWorker.exe

```

## 5. Attack Timeline

| Timestamp | Behavior | Process | Detail |
|---|---|---|---|
| `2026-06-17 08:12:34` | **LdrLoadDll** | `sysmon64.exe` | `` |
| `2026-06-17 08:12:34` | **LdrLoadDll** | `sc.exe` | `` |
| `2026-06-17 08:12:36` | **LdrLoadDll** | `taskhostw.exe` | `` |
| `2026-06-17 08:12:59` | **RegSetValueEx** | `Explorer.EXE` | `` |
| `2026-06-17 08:13:02` | **LdrLoadDll** | `wevtutil.exe` | `` |
| `2026-06-17 08:14:20` | **LdrLoadDll** | `wermgr.exe` | `` |
| `2026-06-17 08:14:20` | **LdrLoadDll** | `MicrosoftEdgeUpdate.exe` | `` |
| `2026-06-17 08:14:20` | **LdrLoadDll** | `OneDriveStandaloneUpdater.exe` | `` |
| `2026-06-17 08:14:21` | **LdrLoadDll** | `taskhostw.exe` | `` |
| `2026-06-17 08:14:21` | **LdrLoadDll** | `sc.exe` | `` |
| `2026-06-17 08:14:21` | **LdrLoadDll** | `DeviceCensus.exe` | `` |
| `2026-06-17 08:14:21` | **LdrLoadDll** | `sc.exe` | `` |
| `2026-06-17 08:14:21` | **LdrLoadDll** | `wsqmcons.exe` | `` |
| `2026-06-17 08:14:21` | **LdrLoadDll** | `rundll32.exe` | `` |
| `2026-06-17 08:14:21` | **LdrLoadDll** | `UsoClient.exe` | `` |
| `2026-06-17 08:14:21` | **LdrLoadDll** | `MoUsoCoreWorker.exe` | `` |
| `2026-06-17 08:14:21` | **LdrLoadDll** | `svchost.exe` | `` |
| `2026-06-17 08:16:41` | **LdrLoadDll** | `smartscreen.exe` | `` |
| `2026-06-17 08:16:41` | **LdrLoadDll** | `69609e89b04d8d27dc47bda2971376cfd760abb40ffe325f00d0cf3303be8906.exe` | `` |
| `2026-06-17 08:16:42` | **RegSetValueEx** | `svchost.exe` | `` |
| `2026-06-17 08:16:45` | **RegSetValueEx** | `69609e89b04d8d27dc47bda2971376cfd760abb40ffe325f00d0cf3303be8906.exe` | `` |
| `2026-06-17 08:16:45` | **DnsQuery** | `69609e89b04d8d27dc47bda2971376cfd760abb40ffe325f00d0cf3303be8906.exe` | `` |
| `2026-06-17 08:17:36` | **LdrLoadDll** | `MpCmdRun.exe` | `` |
| `2026-06-17 08:17:36` | **DnsQuery** | `69609e89b04d8d27dc47bda2971376cfd760abb40ffe325f00d0cf3303be8906.exe` | `` |
| `2026-06-17 08:17:36` | **LdrLoadDll** | `MpCmdRun.exe` | `` |
| `2026-06-17 08:17:37` | **NtCreateFile** | `MpCmdRun.exe` | `` |
| `2026-06-17 08:17:53` | **DnsQuery** | `69609e89b04d8d27dc47bda2971376cfd760abb40ffe325f00d0cf3303be8906.exe` | `` |
| `2026-06-17 08:17:59` | **LdrLoadDll** | `FileCoAuth.exe` | `` |
| `2026-06-17 08:18:10` | **LdrLoadDll** | `taskhostw.exe` | `` |
| `2026-06-17 08:18:10` | **LdrLoadDll** | `svchost.exe` | `` |

## 6. Evidence Graph Summary

| Source Node | Relation | Target Node |
|---|---|---|
| `proc:5468` | **created** | `proc:4912` |
| `proc:5468` | **created** | `proc:7120` |
| `proc:5468` | **created** | `proc:5956` |
| `proc:1332` | **created** | `proc:6940` |
| `proc:1332` | **created** | `proc:1616` |
| `proc:1332` | **created** | `proc:3500` |
| `proc:1332` | **created** | `proc:4592` |
| `proc:1332` | **created** | `proc:2704` |
| `proc:1332` | **created** | `proc:1756` |
| `proc:1332` | **created** | `proc:1736` |
| `proc:1332` | **created** | `proc:5900` |
| `proc:1332` | **created** | `proc:2252` |
| `proc:1332` | **created** | `proc:7164` |
| `proc:1332` | **created** | `proc:7096` |
| `proc:1332` | **created** | `proc:6716` |
| `proc:1332` | **created** | `proc:948` |
| `proc:1332` | **created** | `proc:4120` |
| `proc:1332` | **created** | `proc:4392` |
| `proc:1332` | **created** | `proc:4276` |
| `proc:1332` | **created** | `proc:3044` |
| `proc:1332` | **created** | `proc:2840` |
| `proc:1332` | **created** | `proc:4340` |
| `proc:1332` | **created** | `proc:2076` |
| `proc:1332` | **created** | `proc:840` |
| `proc:1332` | **created** | `proc:6232` |
| `proc:1332` | **created** | `proc:3372` |
| `proc:1332` | **created** | `proc:4840` |
| `proc:1332` | **created** | `proc:2348` |
| `proc:1332` | **created** | `proc:2024` |
| `proc:1332` | **created** | `proc:5332` |
| `proc:1332` | **created** | `proc:6224` |
| `proc:1332` | **created** | `proc:1776` |
| `proc:1332` | **created** | `proc:1224` |
| `proc:1332` | **created** | `proc:2320` |
| `proc:1332` | **created** | `proc:1652` |
| `proc:1332` | **created** | `proc:4036` |
| `proc:1332` | **created** | `proc:6040` |
| `proc:1332` | **created** | `proc:6400` |
| `proc:1332` | **created** | `proc:4544` |
| `proc:1332` | **created** | `proc:6312` |

> Total graph edges: 40

## 7. Kill Chain Phases — Detailed

### Phase 1: Persistence

| TTP | Technique | Confidence | Tier | Severity | Rules | Indicators |
|---|---|---|---|---|---|---|
| **T1574.002** | DLL Side-Loading | 0.193 | ⚪ weak | 🟡 medium | `CAR-2020-11-003` | `LdrLoadDll` |
| **T1547.001** | Registry Run Keys / Startup Folder | 0.175 | ⚪ weak | 🟡 medium | `sigma:registry_run_key` | `PersistenceRegistry` |

> **→ Transition:** Kill-chain progression: Persistence stage (phase 5) enabled Defense Evasion (phase 7). Techniques T1574.002, T1547.001 created conditions for T1112, T1564.004.

### Phase 2: Defense Evasion

| TTP | Technique | Confidence | Tier | Severity | Rules | Indicators |
|---|---|---|---|---|---|---|
| **T1112** | Modify Registry | 0.253 | ⚪ weak | 🟡 medium | `CAR-2019-03-003` | `PersistenceRegistry, RegSetValueEx` |
| **T1564.004** | NTFS File Attributes | 0.225 | ⚪ weak | 🟠 high | `CAR-2020-08-001` | `NtCreateFile` |

> **→ Transition:** Kill-chain progression: Defense Evasion stage (phase 7) enabled Command and Control (phase 12). Techniques T1112, T1564.004 created conditions for T1071.004.

### Phase 3: Command and Control

| TTP | Technique | Confidence | Tier | Severity | Rules | Indicators |
|---|---|---|---|---|---|---|
| **T1071.004** | DNS | 0.225 | ⚪ weak | 🟠 high | `CAR-2019-11-001` | `DnsQuery` |

## 8. Evidence Correlation & Confidence Explanation

### T1112 — Modify Registry (Defense Evasion)
**Confidence:** `0.253` | **Tier:** ⚪ weak

**Evidence Fusion:** `PersistenceRegistry`, `RegSetValueEx`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.85): +0.15
- Indicator Quality (solid evidence): +0.10
- Domain Evidence (host-centric): +0.08
- Penalty — prerequisite tactics not observed (['Execution', 'Initial Access']): -0.02

### T1071.004 — DNS (Command and Control)
**Confidence:** `0.225` | **Tier:** ⚪ weak

**Evidence Fusion:** `DnsQuery`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.85): +0.15
- Indicator Quality (low significance evidence): +0.04
- Domain Evidence (network-centric): +0.08
- Severity Multiplier (high × 1.15): +0.03
- Penalty — prerequisite tactics not observed (['Execution', 'Initial Access']): -0.02

### T1564.004 — NTFS File Attributes (Defense Evasion)
**Confidence:** `0.225` | **Tier:** ⚪ weak

**Evidence Fusion:** `NtCreateFile`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.85): +0.15
- Indicator Quality (low significance evidence): +0.04
- Domain Evidence (host-centric): +0.08
- Severity Multiplier (high × 1.15): +0.03
- Penalty — prerequisite tactics not observed (['Execution', 'Initial Access']): -0.02

### T1574.002 — DLL Side-Loading (Persistence)
**Confidence:** `0.193` | **Tier:** ⚪ weak

**Evidence Fusion:** `LdrLoadDll`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.85): +0.15
- Indicator Quality (low significance evidence): +0.04
- Domain Evidence (host-centric): +0.08
- Penalty — prerequisite tactics not observed (['Execution']): -0.02

### T1547.001 — Registry Run Keys / Startup Folder (Persistence)
**Confidence:** `0.175` | **Tier:** ⚪ weak

**Evidence Fusion:** `PersistenceRegistry`

**Confidence Breakdown:**
- Rule Count (1 rule): +0.04
- Penalty — single uncorroborated rule: -0.10
- Analytic Quality (avg engine trust 0.75): +0.14
- Indicator Quality (low significance evidence): +0.04
- Domain Evidence (host-centric): +0.08
- Penalty — prerequisite tactics not observed (['Execution']): -0.02

## 9. Rule Trace

| Engine | Rule ID | Technique |
|---|---|---|
| `CAR` | `CAR-2019-11-001` | DNS |
| `CAR` | `CAR-2020-08-001` | NTFS File Attributes |
| `CAR` | `CAR-2019-03-003` | Modify Registry |
| `SIGMA` | `sigma:registry_run_key` | Registry Run Keys / Startup Folder |
| `CAR` | `CAR-2020-11-003` | DLL Side-Loading |

## 10. ATT&CK Tactics Summary

| # | Tactic | Kill-Chain Phase |
|---|---|---|
| 5 | **Persistence** | Phase 5 |
| 7 | **Defense Evasion** | Phase 7 |
| 12 | **Command and Control** | Phase 12 |

## 11. Indicators of Compromise (IOC Table)

| Type | Value |
|---|---|
| **Behavior Indicator** | `DnsQuery` |
| **Behavior Indicator** | `NtCreateFile` |
| **Behavior Indicator** | `PersistenceRegistry` |
| **Behavior Indicator** | `RegSetValueEx` |
| **Behavior Indicator** | `LdrLoadDll` |

---
## Appendix

- **Sample:** `grunt8`
- **Threat Score:** 45.2 / 100
- **Verdict:** 🟡 Suspicious Activity — Investigate
