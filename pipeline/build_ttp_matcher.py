import os
import ast
import json
import re
from collections import defaultdict


CAPE_PATH = "./cape1"
OUTPUT_FILE = "ttp_matcher.json"


NON_SCORING_INDICATORS = {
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

BEHAVIOR_ALIASES = {
    "HTTP_POST": "HTTP_POST_C2",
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

# Network behaviors that are useful context but too common to be key indicators.
GENERIC_BEHAVIORS = {
    "DNS_QUERY",
    "HTTP_GET",
    "TLS_HANDSHAKE",
}

# ATT&CK-oriented stage taxonomy used to generate stage profiles.  A behavior
# can occur in more than one stage, so values are tuples rather than strings.
BEHAVIOR_STAGES = {
    "DNS_QUERY": ("Recon",),
    "DNS_BURST": ("CommandAndControl",),
    "DNS_HIGH_ENTROPY": ("CommandAndControl",),
    "DNS_TXT_QUERY": ("CommandAndControl", "Exfiltration"),
    "HTTP_GET": ("CommandAndControl",),
    "HTTP_GET_PAYLOAD": ("InitialAccess",),
    "HTTP_POST_C2": ("CommandAndControl",),
    "HTTP_POST_AUTH": ("CredentialAccess",),
    "HTTP_POST_UPLOAD": ("Exfiltration",),
    "HTTP_API": ("CommandAndControl",),
    "TLS_HANDSHAKE": ("CommandAndControl",),
    "SMB": ("LateralMovement",),
    "SMB_ADMIN_SHARE": ("LateralMovement",),
    "SMB_AUTH": ("LateralMovement",),
    "SMB_ENUMERATION": ("Recon", "LateralMovement"),
    "AUTH_ATTEMPT": ("CredentialAccess", "LateralMovement"),
    "RDP": ("InitialAccess", "LateralMovement"),
    "SSH": ("InitialAccess", "LateralMovement"),
    "SMTP": ("InitialAccess",),
    "FILE_DOWNLOAD": ("InitialAccess",),
    "FTP": ("Exfiltration",),
}

HIGH_SIGNIFICANCE_BEHAVIORS = {
    "AUTH_ATTEMPT",
    "DNS_BURST",
    "DNS_HIGH_ENTROPY",
    "DNS_TXT_QUERY",
    "FILE_DOWNLOAD",
    "FTP",
    "HTTP_GET_PAYLOAD",
    "HTTP_POST_AUTH",
    "HTTP_POST_C2",
    "HTTP_POST_UPLOAD",
    "RDP",
    "SMB",
    "SMB_ADMIN_SHARE",
    "SMB_AUTH",
    "SMB_ENUMERATION",
    "SMTP",
    "SSH",
}


def canonicalize_api(api_name):
    """
    Normalize representation-only API variants.
    Keep behavioral differences intact.
    """

    if not api_name:
        return api_name

    api = api_name.strip()

    # Collapse ANSI/Unicode suffixes.
    api = re.sub(r"[AW]$", "", api)

    # Collapse pointer-sized API spelling variants.
    api = re.sub(r"Ptr$", "", api)

    return api


def canonicalize_behavior_indicator(indicator):
    canonical = canonicalize_api(indicator)

    if not canonical:
        return canonical

    if "\\" in canonical or "/" in canonical:
        return canonical.lower()

    return BEHAVIOR_ALIASES.get(canonical, canonical)


def is_scoring_indicator(indicator):
    if not indicator or indicator in NON_SCORING_INDICATORS:
        return False

    if "\\" in indicator or "/" in indicator:
        return True

    if " " in indicator or "%" in indicator:
        return False

    return re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", indicator) is not None


def build_scoring_sequence(sequence):
    scoring_sequence = []

    for stage in sequence:
        scoring_stage = []
        seen = set()

        for indicator in stage:
            canonical = canonicalize_behavior_indicator(indicator)

            if not is_scoring_indicator(canonical):
                continue

            if canonical in seen:
                continue

            scoring_stage.append(canonical)
            seen.add(canonical)

        if scoring_stage:
            scoring_sequence.append(scoring_stage)

    return scoring_sequence


def ordered_sequence(sequence_steps):
    ordered = []

    for step in sorted(sequence_steps):
        merged = set()

        for group in sequence_steps[step]:
            merged.update(group)

        ordered.append(sorted(merged))

    return ordered


def build_behavior_counts(sequence):
    """Count canonical indicators across signature stages."""
    counts = defaultdict(int)
    for stage in sequence:
        for indicator in stage:
            canonical = canonicalize_behavior_indicator(indicator)
            if is_scoring_indicator(canonical):
                counts[canonical] += 1
    return dict(sorted(counts.items()))


def build_stage_profile(behaviors):
    """Group canonical behaviors by ATT&CK-relevant stage."""
    stages = defaultdict(list)
    for behavior in sorted(set(behaviors)):
        for stage in BEHAVIOR_STAGES.get(behavior, ()):
            stages[stage].append(behavior)
    return dict(sorted(stages.items()))


def add_behavior_profiles(rules):
    """Add presence, rarity-derived indicators, counts, and stages in-place."""
    ttp_presence = {}
    for ttp, entries in rules.items():
        ttp_presence[ttp] = {
            behavior
            for entry in entries
            for behavior in entry["behavior_presence"]
        }

    document_frequency = defaultdict(int)
    for behaviors in ttp_presence.values():
        for behavior in behaviors:
            document_frequency[behavior] += 1

    total_ttps = max(len(ttp_presence), 1)
    for ttp, entries in rules.items():
        hinted = set(TTP_KEY_INDICATORS.get(ttp, ()))
        for entry in entries:
            candidates = [
                behavior
                for behavior in entry["behavior_presence"]
                if behavior not in GENERIC_BEHAVIORS
            ]

            def indicator_rank(behavior):
                rarity = 1.0 - (document_frequency[behavior] / total_ttps)
                return (
                    behavior in hinted,
                    behavior in HIGH_SIGNIFICANCE_BEHAVIORS,
                    rarity,
                    behavior,
                )

            selected = [
                behavior
                for behavior in candidates
                if behavior in hinted
                or behavior in HIGH_SIGNIFICANCE_BEHAVIORS
                or document_frequency[behavior] <= max(1, total_ttps // 4)
            ]
            if not selected and candidates:
                selected = [max(candidates, key=indicator_rank)]

            entry["key_indicators"] = sorted(
                set(selected), key=indicator_rank, reverse=True
            )[:8]
            entry["stages"] = build_stage_profile(entry["behavior_presence"])


# Technique knowledge only ranks indicators actually present in a profile.
TTP_KEY_INDICATORS = {
    # Lateral Movement – Exploitation of Remote Services (SMB/Windows Admin Shares)
    "T1210": ["SMB", "SMB_ADMIN_SHARE", "AUTH_ATTEMPT"],
    "T1021.002": ["SMB", "SMB_ADMIN_SHARE", "SMB_AUTH"],
    # Command-and-Control
    "T1071": ["HTTP_POST_C2", "DNS_HIGH_ENTROPY", "DNS_BURST"],
    "T1071.001": ["HTTP_POST_C2", "HTTP_GET", "DNS_QUERY"],
    "T1071.004": ["DNS_HIGH_ENTROPY", "DNS_TXT_QUERY", "DNS_BURST"],
    "T1090": ["TLS_HANDSHAKE", "HTTP_POST_C2"],
    "T1132": ["HTTP_POST_C2", "DNS_HIGH_ENTROPY"],
    # Exfiltration
    "T1048": ["HTTP_POST_UPLOAD", "FTP", "DNS_TXT_QUERY"],
    "T1041": ["HTTP_POST", "HTTP_POST_C2"],
    # Credential Access
    "T1110": ["AUTH_ATTEMPT", "SMB_AUTH"],
    "T1212": ["AUTH_ATTEMPT", "KERBEROS"],
    # Discovery / Recon
    "T1046": ["SMB_ENUMERATION", "DNS_QUERY"],
    "T1018": ["SMB_ENUMERATION", "AUTH_ATTEMPT"],
    # Initial Access
    "T1133": ["RDP", "SSH", "AUTH_ATTEMPT"],
    "T1566": ["SMTP", "HTTP_GET", "FILE_DOWNLOAD"],
    # Persistence / Supply Chain
    "T1195": ["HTTP_GET", "FILE_DOWNLOAD", "DNS_QUERY"],
    "T1195.002": ["FILE_DOWNLOAD", "HTTP_GET_PAYLOAD"],
}


class SignatureExtractor(ast.NodeVisitor):

    def __init__(self):
        self.sequence_steps = {}

    def visit_FunctionDef(self, node):

        if node.name == "on_call":
            self.parse_on_call(node)

        self.generic_visit(node)

    def parse_on_call(self, func_node):

        for stmt in func_node.body:

            if isinstance(stmt, ast.If):
                self.parse_if_chain(stmt)

    def parse_if_chain(self, node):

        current = node

        while current:

            seq = self.get_sequence_num(
                current.test
            )

            indicators = set()

            # Extract from IF condition
            indicators.update(
                self.extract_apis(
                    current.test
                )
            )

            # Extract from IF body
            indicators.update(
                self.extract_body(
                    current.body
                )
            )

            if seq is None and indicators:
                seq = 0

            if indicators:
                self.sequence_steps.setdefault(
                    seq,
                    []
                ).append(indicators)

            # Handle elif
            if (
                current.orelse
                and isinstance(
                    current.orelse[0],
                    ast.If
                )
            ):
                current = current.orelse[0]
            else:
                break

    def get_sequence_num(self, node):

        if isinstance(node, ast.BoolOp):

            for value in node.values:

                result = self.get_sequence_num(
                    value
                )

                if result is not None:
                    return result

        elif isinstance(node, ast.Compare):

            if (
                isinstance(
                    node.left,
                    ast.Attribute
                )
                and node.left.attr
                == "sequence"
            ):

                try:
                    return ast.literal_eval(
                        node.comparators[0]
                    )
                except:
                    pass

        return None

    def extract_apis(self, node):

        apis = set()
        self.walk_condition(
            node,
            apis
        )
        return apis

    def walk_condition(
        self,
        node,
        apis
    ):

        if isinstance(node, ast.BoolOp):

            for value in node.values:
                self.walk_condition(
                    value,
                    apis
                )

        elif isinstance(node, ast.Compare):

            left = node.left

            # call["api"] == "NtCreateFile"
            if (
                isinstance(
                    left,
                    ast.Subscript
                )
                and isinstance(
                    left.value,
                    ast.Name
                )
                and left.value.id
                == "call"
            ):

                try:

                    value = ast.literal_eval(
                        node.comparators[0]
                    )

                    if (
                        isinstance(
                            value,
                            str
                        )
                        and len(value) > 2
                    ):
                        apis.add(value)

                except:
                    pass

        elif isinstance(node, ast.Call):

            # startswith(...)
            if (
                isinstance(
                    node.func,
                    ast.Attribute
                )
                and node.func.attr
                == "startswith"
            ):

                try:

                    prefix = ast.literal_eval(
                        node.args[0]
                    )

                    if isinstance(
                        prefix,
                        str
                    ):
                        apis.add(prefix)

                except:
                    pass

    def extract_body(
        self,
        body
    ):

        indicators = set()

        ignored = {
            "ProcessHandle",
            "ProcessId",
            "ProcessName",
            "ProcessIdentifier"
        }

        for stmt in body:

            for node in ast.walk(stmt):

                # String constants
                if isinstance(
                    node,
                    ast.Constant
                ):

                    if not isinstance(
                        node.value,
                        str
                    ):
                        continue

                    s = (
                        node.value
                        .strip()
                    )

                    if not s:
                        continue

                    lower = s.lower()

                    # Device paths
                    if (
                        "\\device\\"
                        in lower
                    ):
                        indicators.add(s)

                    # Interesting APIs
                    elif (
                        s.startswith("Nt")
                        or s.startswith("Zw")
                        or "Process" in s
                    ):

                        if s not in ignored:
                            indicators.add(s)

                # Comparisons in body
                elif isinstance(
                    node,
                    ast.Compare
                ):

                    try:

                        val = (
                            ast.literal_eval(
                                node.comparators[
                                    0
                                ]
                            )
                        )

                        if (
                            isinstance(
                                val,
                                str
                            )
                        ):

                            if (
                                val.startswith(
                                    "Nt"
                                )
                                or val.startswith(
                                    "Zw"
                                )
                                or "\\device\\"
                                in val.lower()
                                or "Process"
                                in val
                            ):

                                if (
                                    val
                                    not in ignored
                                ):
                                    indicators.add(
                                        val
                                    )

                    except:
                        pass

        return indicators


def extract_filter_apis(
    class_node
):

    apis = set()

    for stmt in class_node.body:

        if not isinstance(
            stmt,
            ast.Assign
        ):
            continue

        for target in stmt.targets:

            if (
                isinstance(
                    target,
                    ast.Name
                )
                and target.id
                == "filter_apinames"
            ):

                value = stmt.value

                try:

                    # set([...])
                    if (
                        isinstance(
                            value,
                            ast.Call
                        )
                        and isinstance(
                            value.func,
                            ast.Name
                        )
                        and value.func.id
                        == "set"
                    ):

                        if value.args:

                            arg = value.args[0]

                            if isinstance(
                                arg,
                                (
                                    ast.List,
                                    ast.Tuple,
                                    ast.Set
                                )
                            ):

                                for elt in arg.elts:

                                    if (
                                        isinstance(
                                            elt,
                                            ast.Constant
                                        )
                                        and isinstance(
                                            elt.value,
                                            str
                                        )
                                    ):

                                        apis.add(
                                            elt.value
                                        )

                except:
                    pass

    return apis


def extract_ttps(
    class_node
):

    ttps = []

    for stmt in class_node.body:

        if isinstance(
            stmt,
            ast.Assign
        ):

            for target in stmt.targets:

                if (
                    isinstance(
                        target,
                        ast.Name
                    )
                    and target.id
                    in [
                        "ttp",
                        "ttps"
                    ]
                ):

                    value = stmt.value

                    if isinstance(
                        value,
                        ast.Constant
                    ):

                        if isinstance(
                            value.value,
                            str
                        ):
                            ttps.append(
                                value.value
                            )

                    elif isinstance(
                        value,
                        ast.List
                    ):

                        for elt in value.elts:

                            if (
                                isinstance(
                                    elt,
                                    ast.Constant
                                )
                                and isinstance(
                                    elt.value,
                                    str
                                )
                            ):
                                ttps.append(
                                    elt.value
                                )

    return ttps


def build_matcher():

    rules = defaultdict(list)

    for root, _, files in os.walk(
        CAPE_PATH
    ):

        for file in files:

            if not file.endswith(".py"):
                continue

            filepath = os.path.join(
                root,
                file
            )

            print(
                f"[*] Processing {file}"
            )

            try:

                with open(
                    filepath,
                    "r",
                    encoding="utf-8"
                ) as f:

                    source = f.read()

                tree = ast.parse(
                    source
                )

            except Exception as e:

                print(
                    f"[!] Failed "
                    f"{file}: {e}"
                )
                continue

            for node in ast.walk(
                tree
            ):

                if not isinstance(
                    node,
                    ast.ClassDef
                ):
                    continue

                ttps = extract_ttps(
                    node
                )

                if not ttps:
                    continue

                extractor = (
                    SignatureExtractor()
                )

                extractor.visit(
                    node
                )

                filter_apis = (
                    extract_filter_apis(
                        node
                    )
                )

                # Merge filter_apis into sequence_steps BEFORE taking any
                # snapshot. The original code captured behavior_sequence
                # first and then appended filter_apis, so scoring_source
                # was built from a stale snapshot that omitted filter APIs
                # whenever on_call body indicators were also present.
                # That caused 195 rules to have incomplete scoring_sequences.
                if filter_apis:

                    extractor.sequence_steps.setdefault(
                        0,
                        []
                    ).append(
                        filter_apis
                    )

                ordered = ordered_sequence(
                    extractor.sequence_steps
                )

                if not ordered:
                    continue

                # Build scoring_sequence from the fully-merged state.
                scoring_source = ordered

                scoring_sequence = build_scoring_sequence(scoring_source)
                behavior_counts = build_behavior_counts(scoring_sequence)
                behavior_presence = sorted(behavior_counts)

                entry = {
                    "signature": file,
                    # Legacy full sequence kept for backward-compat /
                    # sequence_similarity (weighted at 10% now).
                    "sequence": ordered,
                    "scoring_sequence": scoring_sequence,
                    # Behavior-centric fields. Counts here represent
                    # signature occurrences; packet-derived profiles can
                    # provide raw activity counts using the same schema.
                    "behavior_presence": behavior_presence,
                    "behavior_counts": behavior_counts,
                }

                for ttp in ttps:

                    rules[ttp].append(
                        dict(entry)
                    )

    add_behavior_profiles(rules)

    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            rules,
            f,
            indent=4
        )

    print(
        f"\n[✓] Saved to "
        f"{OUTPUT_FILE}"
    )


if __name__ == "__main__":
    build_matcher()
