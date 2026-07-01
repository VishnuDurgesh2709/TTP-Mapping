import json
import math
import re
from collections import Counter


class TTPConfidenceMatcher:

    def __init__(self, rule_file):

        with open(rule_file, "r", encoding="utf-8") as f:
            self.rules = json.load(f)

        self.behavior_aliases = {
            "FindWindowEx": "FindWindow",
            "NtOpenProcess": "OpenProcess",
            "NtOpenSection": "NtCreateSection",
            "NtReadVirtualMemory": "ReadProcessMemory",
            "NtWow64ReadVirtualMemory64": "ReadProcessMemory",
            "NtWriteVirtualMemory": "WriteProcessMemory",
            "NtWow64WriteVirtualMemory64": "WriteProcessMemory",
            "NtAllocateVirtualMemory": "VirtualAllocEx",
            "NtQueryValueKey": "RegQueryValueEx",
            "NtSetValueKey": "RegSetValueEx",
            "NtCreateUserProcess": "CreateProcessInternal",
        }

        self.non_scoring_indicators = {
            "OriginalProcessName",
            "OriginalProcessPath",
            "Process",
            "ProcessHandle",
            "ProcessId",
            "ProcessIdentifier",
            "ProcessInformation",
            "ProcessInformationClass",
            "ProcessName",
        }

        self.api_weights = {
            # ---- Process injection / manipulation ----
            "OpenProcess": 0.3,
            "NtOpenProcess": 0.3,
            "CreateProcess": 0.25,
            "CreateProcessInternal": 0.35,
            "NtCreateUserProcess": 0.35,
            "ReadFile": 0.2,
            "Sleep": 0.1,
            "ReadProcessMemory": 0.5,
            "VirtualAllocEx": 0.75,
            "VirtualProtectEx": 0.55,
            "FindWindow": 0.35,
            "FindWindowEx": 0.35,
            "WriteProcessMemory": 0.95,
            "NtMapViewOfSection": 0.9,
            "NtCreateSection": 0.7,
            "NtSetContextThread": 0.9,
            "NtGetContextThread": 0.8,
            "NtResumeThread": 0.8,
            "NtResumeProcess": 0.8,
            "NtSuspendThread": 0.55,
            "NtUnmapViewOfSection": 1.0,
            "CreateRemoteThread": 1.0,
            "NtCreateThread": 1.0,
            "NtCreateThreadEx": 1.0,
            "NtQueueApcThread": 1.0,
            "QueueUserAPC": 1.0,
            "SetWindowLong": 0.45,
            "SendNotifyMessage": 0.45,
            "SetWindowsHookEx": 0.55,
            "NtProtectVirtualMemory": 0.55,

            # ---- Privilege escalation / token abuse ----
            "AdjustTokenPrivileges": 1.0,
            "NtRaiseHardError": 0.6,

            # ---- Credential access ----
            "MiniDumpWriteDump": 1.0,
            "Process32Next": 0.25,
            "CreateToolhelp32Snapshot": 0.2,
            "Module32Next": 0.2,

            # ---- Persistence / autostart / services ----
            "RegSetValueEx": 0.55,
            "NtSetValueKey": 0.55,
            "RegCreateKeyEx": 0.5,
            "NtCreateKey": 0.5,
            "RegOpenKeyEx": 0.2,
            "NtOpenKey": 0.2,
            "NtOpenKeyEx": 0.2,
            "RegQueryValueEx": 0.2,
            "NtQueryValueKey": 0.2,
            "RegEnumKeyEx": 0.2,
            "CreateService": 0.7,
            "OpenService": 0.3,
            "ControlService": 0.6,
            "StartService": 0.6,

            # ---- File system / dropper / staging ----
            "NtCreateFile": 0.3,
            "NtWriteFile": 0.35,
            "NtReadFile": 0.2,
            "NtOpenFile": 0.2,
            "NtDeleteFile": 0.5,
            "DeleteFile": 0.5,
            "MoveFile": 0.35,
            "MoveFileEx": 0.35,
            "MoveFileWithProgress": 0.35,
            "MoveFileWithProgressTransacted": 0.35,
            "CopyFile": 0.3,
            "CopyFileEx": 0.3,
            "WriteFile": 0.35,
            "SetFileAttributes": 0.4,
            "NtSetInformationFile": 0.3,
            "NtQueryAttributesFile": 0.15,
            "NtQueryInformationFile": 0.15,
            "FindFirstFileEx": 0.2,
            "DeviceIoControl": 0.4,
            "NtDeviceIoControlFile": 0.4,
            "NtDeviceIOControl": 0.4,

            # ---- Module / DLL loading (defense evasion, side-loading) ----
            "LdrLoadDll": 0.35,
            "LdrGetDllHandle": 0.2,
            "LdrGetProcedureAddress": 0.15,

            # ---- Network / C2 / exfiltration ----
            "InternetOpen": 0.2,
            "InternetOpenUrl": 0.5,
            "InternetConnect": 0.4,
            "InternetReadFile": 0.35,
            "InternetCrackUrl": 0.2,
            "HttpOpenRequest": 0.5,
            "HttpSendRequest": 0.5,
            "URLDownloadToFile": 0.8,
            "UrlDownloadToFile": 0.8,
            "URLDownloadToCacheFile": 0.8,
            "WinHttpOpen": 0.2,
            "WinHttpConnect": 0.4,
            "WinHttpOpenRequest": 0.5,
            "WinHttpSendRequest": 0.5,
            "WinHttpGetProxyForUrl": 0.3,
            "WSAConnect": 0.35,
            "WSASend": 0.4,
            "ConnectEx": 0.35,
            "connect": 0.35,
            "send": 0.4,
            "recv": 0.3,
            "SslEncryptPacket": 0.55,
            "SslDecryptPacket": 0.45,
            "DnsQuery": 0.3,
            "DnsQuery_": 0.3,
            "GetAddrInfo": 0.2,
            "GetAddrInfoEx": 0.2,

            # ---- Scripting / execution ----
            "JsEval": 0.7,
            "COleScript_ParseScriptText": 0.6,
            "CDocument_write": 0.45,
            "ShellExecuteEx": 0.55,
            "WMI_ExecQuery": 0.5,
            "IWbemServices_ExecMethod": 0.6,
            "IWbemServices_ExecMethodAsync": 0.6,
            "CoCreateInstance": 0.25,
            "CoGetClassObject": 0.25,

            # ---- Discovery / recon ----
            "GetComputerName": 0.15,
            "GetUserName": 0.15,
            "GetUserDefaultLCID": 0.1,
            "GetUserDefaultLocaleName": 0.1,
            "GetKeyboardLayout": 0.1,
            "NetUserGetInfo": 0.25,
            "SystemParametersInfo": 0.1,
            "EnumDisplayDevices": 0.15,
            "GlobalMemoryStatusEx": 0.15,
            "GetVolumeNameForVolumeMountPoint": 0.15,
            "SHGetFolderPath": 0.1,
            "SetupDiGetClassDevs": 0.15,
            "EnumDeviceDrivers": 0.2,
            "K32EnumDeviceDrivers": 0.2,
            "WNetGetProviderName": 0.15,
            "NtQuerySystemInformation": 0.2,
            "NtQueryInformationProcess": 0.2,
            "NtQueryDirectoryObject": 0.15,
            "NtOpenDirectoryObject": 0.15,

            # ---- Anti-analysis / anti-debug ----
            "CheckRemoteDebuggerPresent": 0.6,
            "DebugActiveProcess": 0.7,
            "AddVectoredExceptionHandler": 0.45,
            "SetUnhandledExceptionFilter": 0.4,
            "OutputDebugString": 0.15,
            "GetLastError": 0.05,
            "SetLastError": 0.05,
            "NtSetInformationThread": 0.4,
            "GetTickCount": 0.15,
            "GetLocalTime": 0.15,
            "GetSystemTime": 0.15,
            "GetSystemTimeAsFileTime": 0.15,
            "NtQuerySystemTime": 0.15,
            "NtDelayExecution": 0.2,
            "GetAsyncKeyState": 0.5,
            "GetCursorPos": 0.2,

            # ---- Process / thread lifecycle ----
            "NtTerminateProcess": 0.4,
            "NtWaitForSingleObject": 0.1,
            "NtClose": 0.05,
            "NtDuplicateObject": 0.35,
            "NtCreateEvent": 0.1,
            "NtOpenEvent": 0.1,

            # ---- Driver / kernel ----
            "NtLoadDriver": 0.9,

            # ---- Crypto ----
            "CryptEncrypt": 0.5,
            "RtlDecompressBuffer": 0.35,

            # ---- Notification / hooking artifacts ----
            "DllLoadNotification": 0.4,
            "rtcEnvironBstr": 0.2,
            "RmStartSession": 0.2,
            "ObtainUserAgentString": 0.2,
        }

        # ---------------------------------------------------
        # Category taxonomy: groups indicators by behavioral
        # intent. Used by behavior_context_score to evaluate
        # *combinations* of categories present in a match,
        # generalizing the previously TTP-specific (T1055/
        # T1003/T1010-only) hand rules to all TTPs.
        # ---------------------------------------------------
        self.indicator_categories = {
            "process_access": {
                "OpenProcess", "ReadProcessMemory", "NtDuplicateObject",
            },
            "memory_write": {
                "WriteProcessMemory", "VirtualAllocEx", "VirtualProtectEx",
                "NtMapViewOfSection", "NtCreateSection", "NtUnmapViewOfSection",
                "NtProtectVirtualMemory",
            },
            "thread_hijack": {
                "CreateRemoteThread", "NtCreateThread", "NtCreateThreadEx",
                "NtQueueApcThread", "QueueUserAPC", "NtSetContextThread",
                "NtGetContextThread", "NtResumeThread", "NtSuspendThread",
                "NtResumeProcess",
            },
            "window_hook_injection": {
                "FindWindow", "FindWindowEx", "SetWindowLong",
                "SendNotifyMessage", "SetWindowsHookEx",
            },
            "credential_dump": {
                "MiniDumpWriteDump", "OpenProcess", "ReadProcessMemory",
                "Process32Next", "CreateToolhelp32Snapshot", "Module32Next",
            },
            "persistence_registry": {
                "RegSetValueEx", "NtSetValueKey", "RegCreateKeyEx", "NtCreateKey",
            },
            "persistence_service": {
                "CreateService", "ControlService", "StartService", "OpenService",
            },
            "file_drop": {
                "NtCreateFile", "NtWriteFile", "WriteFile", "CopyFile",
                "CopyFileEx", "MoveFile", "MoveFileEx",
                "MoveFileWithProgress", "MoveFileWithProgressTransacted",
                "SetFileAttributes",
            },
            "file_cleanup": {
                "NtDeleteFile", "DeleteFile",
            },
            "dll_loading": {
                "LdrLoadDll", "LdrGetDllHandle", "LdrGetProcedureAddress",
            },
            "network_download": {
                "URLDownloadToFile", "UrlDownloadToFile", "URLDownloadToCacheFile",
                "InternetOpenUrl", "InternetReadFile", "HttpOpenRequest",
                "HttpSendRequest", "WinHttpOpenRequest", "WinHttpSendRequest",
            },
            "network_c2": {
                "InternetConnect", "WinHttpConnect", "WSAConnect", "ConnectEx",
                "connect", "send", "recv", "WSASend", "SslEncryptPacket",
                "SslDecryptPacket",
            },
            "dns_resolution": {
                "DnsQuery", "DnsQuery_", "GetAddrInfo", "GetAddrInfoEx",
            },
            "script_execution": {
                "JsEval", "COleScript_ParseScriptText", "CDocument_write",
                "ShellExecuteEx", "WMI_ExecQuery", "IWbemServices_ExecMethod",
                "IWbemServices_ExecMethodAsync", "CoCreateInstance",
                "CoGetClassObject",
            },
            "discovery": {
                "GetComputerName", "GetUserName", "GetUserDefaultLCID",
                "GetUserDefaultLocaleName", "GetKeyboardLayout", "NetUserGetInfo",
                "SystemParametersInfo", "EnumDisplayDevices",
                "GlobalMemoryStatusEx", "GetVolumeNameForVolumeMountPoint",
                "SHGetFolderPath", "SetupDiGetClassDevs", "EnumDeviceDrivers",
                "K32EnumDeviceDrivers", "WNetGetProviderName",
                "NtQuerySystemInformation", "NtQueryInformationProcess",
                "NtQueryDirectoryObject", "NtOpenDirectoryObject",
            },
            "anti_analysis": {
                "CheckRemoteDebuggerPresent", "DebugActiveProcess",
                "AddVectoredExceptionHandler", "SetUnhandledExceptionFilter",
                "OutputDebugString", "GetLastError", "SetLastError",
                "NtSetInformationThread", "GetTickCount", "GetLocalTime",
                "GetSystemTime", "GetSystemTimeAsFileTime", "NtQuerySystemTime",
                "NtDelayExecution", "GetAsyncKeyState", "GetCursorPos",
            },
            "privilege_escalation": {
                "AdjustTokenPrivileges", "NtRaiseHardError",
            },
            "driver_load": {
                "NtLoadDriver",
            },
            "crypto": {
                "CryptEncrypt", "RtlDecompressBuffer",
            },
        }

        # ---------------------------------------------------
        # Combo rules: pairs/sets of categories that, when
        # ALL present among matched indicators, indicate a
        # strong behavioral chain regardless of which specific
        # TTP is being scored. Each combo contributes its
        # weight once if satisfied. This replaces the per-TTP
        # boolean scoring previously limited to T1055/T1003.
        # ---------------------------------------------------
        self.category_combo_rules = [
            ({"process_access", "memory_write"}, 0.30),
            ({"memory_write", "thread_hijack"}, 0.35),
            ({"process_access", "window_hook_injection"}, 0.15),
            ({"window_hook_injection"}, 0.45),
            ({"credential_dump"}, 0.45),
            ({"process_access", "credential_dump"}, 0.10),
            ({"persistence_registry"}, 0.30),
            ({"persistence_service"}, 0.30),
            ({"file_drop", "network_download"}, 0.35),
            ({"network_download"}, 0.25),
            ({"network_c2"}, 0.20),
            ({"network_c2", "dns_resolution"}, 0.10),
            ({"script_execution"}, 0.30),
            ({"file_drop", "script_execution"}, 0.15),
            ({"dll_loading", "file_drop"}, 0.15),
            ({"discovery"}, 0.20),
            ({"anti_analysis"}, 0.20),
            ({"privilege_escalation"}, 0.30),
            ({"driver_load"}, 0.40),
            ({"file_cleanup"}, 0.15),
            ({"crypto", "network_c2"}, 0.20),
        ]

        # ---------------------------------------------------
        # ttp_profiles: severity_multiplier / weak_single_cap.
        # default_profile now applies to every TTP not listed
        # explicitly, replacing the previous behavior where
        # only T1010/T1003/T1055 received any tuning at all.
        # Explicit entries remain for TTPs where the default
        # would over/under-weight known high/low severity
        # techniques (e.g. broad discovery TTPs need a lower
        # cap to reduce false-positive noise; driver loads and
        # ransomware-impact TTPs need a higher cap since even a
        # single strong indicator is meaningful).
        # ---------------------------------------------------
        self.default_profile = {
            "severity_multiplier": 1.0,
            "weak_single_cap": 0.25,
        }

        self.ttp_profiles = {
            "T1010": {
                "severity_multiplier": 0.65,
                "weak_single_cap": 0.18,
            },
            "T1003": {
                "severity_multiplier": 1.10,
                "weak_single_cap": 0.30,
            },
            "T1003.002": {
                "severity_multiplier": 1.10,
                "weak_single_cap": 0.30,
            },
            "T1003.004": {
                "severity_multiplier": 1.10,
                "weak_single_cap": 0.30,
            },
            "T1055": {
                "severity_multiplier": 1.05,
                "weak_single_cap": 0.28,
            },
            "T1055.004": {
                "severity_multiplier": 1.05,
                "weak_single_cap": 0.28,
            },
            "T1547": {
                "severity_multiplier": 1.05,
                "weak_single_cap": 0.35,
            },
            "T1547.006": {
                "severity_multiplier": 1.05,
                "weak_single_cap": 0.35,
            },
            "T1486": {
                "severity_multiplier": 1.10,
                "weak_single_cap": 0.35,
            },
            "T1490": {
                "severity_multiplier": 1.05,
                "weak_single_cap": 0.30,
            },
            "T1082": {
                "severity_multiplier": 0.80,
                "weak_single_cap": 0.18,
            },
            "T1057": {
                "severity_multiplier": 0.80,
                "weak_single_cap": 0.18,
            },
            "T1083": {
                "severity_multiplier": 0.80,
                "weak_single_cap": 0.18,
            },
            "T1012": {
                "severity_multiplier": 0.75,
                "weak_single_cap": 0.18,
            },
            "T1016": {
                "severity_multiplier": 0.75,
                "weak_single_cap": 0.18,
            },
            "T1016.001": {
                "severity_multiplier": 0.75,
                "weak_single_cap": 0.18,
            },
            "T1033": {
                "severity_multiplier": 0.75,
                "weak_single_cap": 0.18,
            },
            "T1007": {
                "severity_multiplier": 0.75,
                "weak_single_cap": 0.18,
            },
            "T1518": {
                "severity_multiplier": 0.75,
                "weak_single_cap": 0.18,
            },
            "T1497": {
                "severity_multiplier": 0.85,
                "weak_single_cap": 0.22,
            },
        }

        self.rule_count = 0
        self.indicator_frequency = Counter()
        self.ttp_frequency = Counter()

        for ttp, entries in self.rules.items():
            self.ttp_frequency[ttp] = len(entries)

            for entry in entries:
                self.rule_count += 1
                sequence = self.scoring_sequence(entry)
                # Only count scoreable indicators in the frequency table.
                # normalize_indicator_list() already strips non-scoring
                # strings (ProcessName, path strings, etc.) the same way
                # TTPNetworkConfidenceMatcher.build_event_frequency() strips
                # transition-label events before building its frequency table.
                unique_indicators = {
                    indicator
                    for stage in sequence
                    for indicator in self.normalize_indicator_list(stage)
                }
                self.indicator_frequency.update(unique_indicators)

    def get_profile(self, ttp):
        """
        Returns the tuning profile for `ttp`, falling back to
        `default_profile` so every TTP gets consistent
        severity_multiplier / weak_single_cap handling instead
        of only the few explicitly listed here.
        """

        return self.ttp_profiles.get(ttp, self.default_profile)

    def scoring_sequence(self, rule):
        """
        Returns the normalized scoring stage list for a rule.
        Prefers the pre-built `scoring_sequence` key (produced by
        build_ttp_matcher) over the raw `sequence` key. Both keys
        contain only scoreable indicators -- non-scoring strings
        (ProcessName, path strings, etc.) are excluded at build time.
        """

        if "scoring_sequence" in rule:
            return rule["scoring_sequence"]

        return rule["sequence"]

    @staticmethod
    def _is_non_scoring_indicator(indicator):
        """
        Returns True for indicators that normalize to an empty string
        and therefore carry no scoring value -- e.g. ProcessName,
        OriginalProcessPath, free-text descriptions containing spaces,
        or path strings containing percent signs.

        This is the API-call analogue of TTPNetworkConfidenceMatcher.
        _is_transition(), which strips synthetic transition-label
        events (DNS_QUERY_TO_HTTP_POST) from network behavior sequences.
        Both helpers exist so that every code path that iterates over
        indicator lists can call a single named guard rather than
        re-implementing the filtering logic inline.
        """
        if not isinstance(indicator, str):
            return True

        text = indicator.strip()

        if not text:
            return True

        # Path strings and free-text descriptions are never scoreable.
        if "\\" in text or "/" in text:
            return False  # these normalize to lowercase paths, still valid

        if " " in text or "%" in text:
            return True

        non_scoring = {
            "OriginalProcessName",
            "OriginalProcessPath",
            "Process",
            "ProcessHandle",
            "ProcessId",
            "ProcessIdentifier",
            "ProcessInformation",
            "ProcessInformationClass",
            "ProcessName",
        }

        import re as _re
        text = _re.sub(r"[AW]$", "", text)
        text = _re.sub(r"Ptr$", "", text)

        return text in non_scoring

    def _real_indicators(self, api_calls):
        """
        Return only scoreable indicators from `api_calls`, filtering
        out anything that _is_non_scoring_indicator() rejects.

        This is the API-call analogue of _real_events() in
        TTPNetworkConfidenceMatcher. Using this named helper instead
        of an inline comprehension ensures the filtering logic is
        defined once and applied consistently across calculate_confidence()
        and any future code paths that consume observed indicator lists.
        """
        return [
            indicator
            for indicator in api_calls
            if not self._is_non_scoring_indicator(indicator)
        ]

    def normalize_indicator(self, indicator):

        if not isinstance(indicator, str):
            return ""

        text = indicator.strip()

        if not text:
            return ""

        if "\\" in text or "/" in text:
            return text.lower()

        text = re.sub(r"[AW]$", "", text)
        text = re.sub(r"Ptr$", "", text)

        if text in self.non_scoring_indicators:
            return ""

        if " " in text or "%" in text:
            return ""

        text = self.behavior_aliases.get(text, text)

        return text

    def normalize_indicator_list(self, indicators):

        normalized = []
        seen = set()

        for indicator in indicators:
            canonical = self.normalize_indicator(indicator)

            if not canonical or canonical in seen:
                continue

            seen.add(canonical)
            normalized.append(canonical)

        return normalized

    def indicator_weight(self, indicator):

        normalized = self.normalize_indicator(indicator)
        base_weight = self.indicator_base_weight(indicator)

        if not normalized:
            return base_weight

        freq = self.indicator_frequency.get(normalized, 1)
        rarity_boost = 1.0 + math.log((self.rule_count + 1) / freq, 2) * 0.35

        return min(base_weight * rarity_boost, base_weight + 0.6)

    def indicator_base_weight(self, indicator):

        normalized = self.normalize_indicator(indicator)

        return self.api_weights.get(indicator, self.api_weights.get(normalized, 0.4))

    def indicators_match(self, observed, expected):

        obs = self.normalize_indicator(observed)
        exp = self.normalize_indicator(expected)

        if not obs or not exp:
            return False

        if obs == exp:
            return True

        # Prefix matching handles builder rules generated from startswith(...)
        if obs.startswith(exp) or exp.startswith(obs):
            return True

        return False

    def score_stage(self, observed_indicators, stage):

        normalized_expected = self.normalize_indicator_list(stage)
        matched_expected = []
        matched_observed = []
        used_indexes = set()

        expected_weights = [self.indicator_weight(indicator) for indicator in normalized_expected]
        total_weight = sum(expected_weights) or 1.0
        matched_weight = 0.0

        for expected in normalized_expected:
            best_index = None
            best_weight = -1.0

            for index, observed in enumerate(observed_indicators):
                if index in used_indexes:
                    continue

                if not self.indicators_match(observed, expected):
                    continue

                observed_weight = self.indicator_weight(observed)
                candidate_weight = max(self.indicator_weight(expected), observed_weight)

                if candidate_weight > best_weight:
                    best_weight = candidate_weight
                    best_index = index

            if best_index is None:
                continue

            used_indexes.add(best_index)
            matched_expected.append(expected)
            matched_observed.append(observed_indicators[best_index])
            matched_weight += self.indicator_weight(expected)

        coverage = matched_weight / total_weight

        return {
            "coverage": coverage,
            "matched_expected": matched_expected,
            "matched_observed": matched_observed,
            "used_indexes": sorted(used_indexes),
            "missing": [indicator for indicator in normalized_expected if indicator not in matched_expected],
            "normalized_expected": normalized_expected,
        }

    def score_rule(self, observed_indicators, rule, ttp=None):

        expected_sequence = self.scoring_sequence(rule)
        # Keep a reference to the scoring sequence so stage_details
        # can correctly label which normalized stage was matched.
        scoring_seq = expected_sequence

        if not expected_sequence:
            return None

        stage_results = [self.score_stage(observed_indicators, stage) for stage in expected_sequence]

        stage_coverages = [result["coverage"] for result in stage_results]
        matched_stage_count = sum(1 for coverage in stage_coverages if coverage > 0)
        total_stages = len(expected_sequence)

        if matched_stage_count == 0:
            return None

        weighted_stage_score = sum(stage_coverages) / total_stages
        weakest_stage = min(stage_coverages)

        matched_positions = [
            min(result["used_indexes"])
            for result in stage_results
            if result["used_indexes"]
        ]

        order_score = self.order_score(matched_positions)

        matched_observed = []
        matched_expected = []

        for result in stage_results:
            matched_observed.extend(result["matched_observed"])
            matched_expected.extend(result["matched_expected"])

        specificity_score = self.specificity_score(matched_expected)
        evidence_strength_score = self.evidence_strength_score(matched_expected)
        behavior_context_score = self.behavior_context_score(ttp, matched_expected)
        exclusivity_score = self.exclusivity_score(expected_sequence)
        completeness_score = self.completeness_score(stage_results)

        base_confidence = (
            (weighted_stage_score * 0.25)
            + (completeness_score * 0.20)
            + (behavior_context_score * 0.25)
            + (evidence_strength_score * 0.15)
            + (specificity_score * 0.10)
            + (exclusivity_score * 0.03)
            + (order_score * 0.02)
        )

        profile = self.get_profile(ttp)
        confidence = base_confidence * profile.get("severity_multiplier", 1.0)

        # Broad single-step signatures need stronger evidence than mere completion.
        if total_stages == 1:
            only_stage_size = len(stage_results[0]["normalized_expected"])
            if only_stage_size >= 4:
                confidence *= max(0.0, 0.35 + (weighted_stage_score ** 1.35) * 0.65)
            elif only_stage_size >= 2:
                confidence *= max(0.0, 0.45 + (weighted_stage_score ** 1.15) * 0.55)

            confidence *= 0.35 + (evidence_strength_score * 0.45) + (behavior_context_score * 0.20)

            if len(set(matched_expected)) == 1 and behavior_context_score < 0.25:
                cap = profile.get("weak_single_cap", 0.22)
                confidence = min(confidence, cap)
        else:
            confidence *= 0.85 + (behavior_context_score * 0.15)

        # Missing stages matter, but should not erase strong alternate TTP evidence.
        confidence *= 0.75 + (max(0.0, weakest_stage) * 0.25)

        # Very partial multi-stage matches should not rank highly.
        if total_stages > 1:
            confidence *= 0.80 + (matched_stage_count / total_stages) * 0.20

        return {
            "confidence": round(min(confidence, 1.0), 3),
            "matched_stages": matched_stage_count,
            "total_stages": total_stages,
            "sequence_score": round(weighted_stage_score, 3),
            "completeness_score": round(completeness_score, 3),
            "specificity_score": round(specificity_score, 3),
            "evidence_strength_score": round(evidence_strength_score, 3),
            "behavior_context_score": round(behavior_context_score, 3),
            "exclusivity_score": round(exclusivity_score, 3),
            "order_score": round(order_score, 3),
            "evidence": matched_observed,
            "matched_expected": matched_expected,
            "stage_details": [
                {
                    "expected": rule["sequence"][index] if index < len(rule.get("sequence", [])) else expected_sequence[index],
                    "scoring_expected": scoring_seq[index],
                    "normalized_expected": stage_results[index]["normalized_expected"],
                    "matched": stage_results[index]["matched_observed"],
                    "coverage": round(stage_results[index]["coverage"], 3),
                    "missing": stage_results[index]["missing"],
                }
                for index in range(total_stages)
            ],
        }

    def order_score(self, positions):

        if len(positions) <= 1:
            return 1.0

        violations = 0

        for index in range(len(positions) - 1):
            if positions[index] >= positions[index + 1]:
                violations += 1

        penalty = violations / (len(positions) - 1)

        return max(0.0, 1.0 - penalty)

    def specificity_score(self, matched_expected):

        total_weight = 0.0

        for indicator in matched_expected:
            total_weight += self.indicator_weight(indicator)

        if total_weight == 0:
            return 0.0

        # Normalize into a stable 0-1 range while rewarding rarer indicators.
        return min(1.0, total_weight / (len(matched_expected) * 1.25))

    def evidence_strength_score(self, matched_expected):

        if not matched_expected:
            return 0.0

        total_weight = sum(self.indicator_base_weight(indicator) for indicator in matched_expected)

        return min(1.0, total_weight / len(matched_expected))

    def behavior_context_score(self, ttp, matched_expected):
        """
        Generalized, category-driven context score.

        Instead of hand-written boolean rules for a handful of
        TTPs (previously only T1055/T1003/T1010), this maps
        each matched indicator to its behavioral category
        (process_access, memory_write, network_c2, persistence_
        registry, etc.) and scores combinations of categories
        present via `category_combo_rules`. This applies
        uniformly across all 104 TTPs in the ruleset, so every
        TTP benefits from context-aware scoring rather than
        falling back to a flat evidence-strength proxy.
        """

        indicators = {
            self.normalize_indicator(indicator)
            for indicator in matched_expected
            if self.normalize_indicator(indicator)
        }

        if not indicators:
            return 0.0

        present_categories = {
            category
            for category, members in self.indicator_categories.items()
            if indicators & members
        }

        if not present_categories:
            # No categorized indicators matched; fall back to a
            # weak evidence-strength proxy as before.
            return min(1.0, self.evidence_strength_score(matched_expected) * 0.4)

        score = 0.0

        for required_categories, weight in self.category_combo_rules:
            if required_categories.issubset(present_categories):
                score += weight

        # Special case retained: T1010 (application window
        # discovery) shouldn't get credit for FindWindow alone,
        # since that single API is heavily reused across
        # injection-style TTPs as a setup step, not the
        # discovery behavior itself.
        if ttp == "T1010" and indicators == {"FindWindow"}:
            return 0.0

        return min(1.0, score)

    def exclusivity_score(self, expected_sequence):

        indicators = [indicator for stage in expected_sequence for indicator in stage]

        if not indicators:
            return 0.0

        scores = []

        for indicator in indicators:
            freq = self.indicator_frequency.get(self.normalize_indicator(indicator), 1)
            scores.append(1.0 / freq)

        raw = sum(scores) / len(scores)

        return min(1.0, raw * max(2.0, math.sqrt(self.rule_count)))

    def completeness_score(self, stage_results):

        if not stage_results:
            return 0.0

        coverages = [result["coverage"] for result in stage_results]

        if len(coverages) == 1:
            return coverages[0]

        matched_ratio = sum(1 for coverage in coverages if coverage > 0) / len(coverages)
        average_coverage = sum(coverages) / len(coverages)
        positive_coverages = [coverage for coverage in coverages if coverage > 0]
        weakest_positive = min(positive_coverages) if positive_coverages else 0.0

        return (
            (average_coverage * 0.55)
            + (matched_ratio * 0.35)
            + (weakest_positive * 0.10)
        )

    def calculate_confidence(self, api_calls, debug=False):
        # Strip non-scoring indicators (ProcessName, path strings, free-text
        # descriptions, etc.) before any scoring begins. This mirrors
        # TTPNetworkConfidenceMatcher.calculate_confidence() stripping
        # transition-label events via _real_events() at the same entry point,
        # ensuring all downstream scoring functions receive a clean input list.
        observed_indicators = self._real_indicators(api_calls)
        results = []

        for ttp, rules in self.rules.items():
            best_match = None
            highest_score = 0.0

            for rule in rules:
                scored = self.score_rule(observed_indicators, rule, ttp)

                if scored is None:
                    continue

                confidence = scored["confidence"]

                if debug:
                    print("\n---------------------")
                    print("TTP:", ttp)
                    print("Signature:", rule.get("signature", "unknown"))
                    print("Expected Sequence:")
                    for index, step in enumerate(rule["sequence"], 1):
                        print(f"Stage {index}:", step)
                    print("Stage Details:", scored["stage_details"])
                    print("Confidence:", confidence)

                if confidence > highest_score:
                    highest_score = confidence
                    best_match = {
                        "ttp": ttp,
                        "signature": rule.get("signature", "unknown"),
                        **scored,
                    }

            if best_match and best_match["confidence"] >= 0.25:
                results.append(best_match)

        return sorted(results, key=lambda item: item["confidence"], reverse=True)


if __name__ == "__main__":

    matcher = TTPConfidenceMatcher("ttp_matcher.json")

    observed_apis = [
        "NtOpenProcess",
        "ReadProcessMemory",
        "FindWindow",
        "SetWindowLong",
        "SendNotifyMessage",
    ]

    print("\n===== DEBUG MODE =====")

    results = matcher.calculate_confidence(observed_apis, debug=True)

    print("\n===== FINAL RESULTS =====")

    if not results:
        print("\nNo TTPs matched.")

    for result in results:
        print("\n---------------------")
        print("TTP:", result["ttp"])
        print("Signature:", result["signature"])
        print("Confidence:", result["confidence"])
        print("Matched:", f"{result['matched_stages']}/{result['total_stages']}")
        print("Sequence Score:", result["sequence_score"])
        print("Completeness Score:", result["completeness_score"])
        print("Specificity Score:", result["specificity_score"])
        print("Evidence Strength Score:", result["evidence_strength_score"])
        print("Behavior Context Score:", result["behavior_context_score"])
        print("Exclusivity Score:", result["exclusivity_score"])
        print("Order Score:", result["order_score"])
        print("Evidence:", result["evidence"])
