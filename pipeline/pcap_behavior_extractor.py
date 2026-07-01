import os
import json
import math
import asyncio
import argparse
import hashlib
import re
from collections import defaultdict, Counter

try:
    import pyshark
except ImportError:  # Aggregation and CLI help do not require packet parsing.
    pyshark = None


TRAINING_PCAP_DIR = "../Downloads"
OUTPUT_FILE = "pcap_behavior_profiles.json"
PCAP_EXTENSIONS = {".pcap", ".pcapng"}

BEHAVIOR_ALIASES = {
    "HTTP_POST": "HTTP_POST_C2",
}

GENERIC_BEHAVIORS = {
    "DNS_QUERY",
    "HTTP_GET",
    "TLS_HANDSHAKE",
}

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


DOWNLOAD_EXTENSIONS = {
    ".exe",
    ".dll",
    ".zip",
    ".rar",
    ".7z",
    ".msi",
    ".ps1",
    ".bat",
    ".js",
    ".vbs",
    ".docm",
    ".xlsm",
    ".iso",
}

SUSPICIOUS_MIME_TYPES = {
    "application/octet-stream",
    "application/x-msdownload",
    "application/x-dosexec",
    "application/vnd.microsoft.portable-executable",
}

AUTH_KEYWORDS = {
    "login",
    "signin",
    "auth",
    "token",
    "oauth",
    "password",
    "credential",
}

UPLOAD_KEYWORDS = {
    "upload",
    "submit",
    "file",
    "attachment",
}

API_KEYWORDS = {
    "api",
    "graphql",
    "rpc",
}

C2_PATH_HINTS = {
    "gate",
    "panel",
    "command",
    "task",
    "beacon",
    "checkin",
    "update",
}

SMB_ADMIN_SHARE_HINTS = {
    "admin$",
    "c$",
    "ipc$",
}

SMB_ENUMERATION_HINTS = {
    "srvsvc",
    "samr",
    "wkssvc",
    "lsarpc",
    "netlogon",
    "enum",
}

DNS_HIGH_ENTROPY_THRESHOLD = 3.8
DNS_BURST_WINDOW_SEC = 2.0
DNS_BURST_MIN_COUNT = 5

# Events that count as "high value" for weighting purposes
HIGH_VALUE_EVENTS = {
    "FILE_DOWNLOAD",
    "HTTP_GET_PAYLOAD",
    "AUTH_ATTEMPT",
    "EMAIL_ACCESS",
    "SMTP",
    "RDP",
    "SSH",
    "HTTP_POST_C2",
    "HTTP_POST_AUTH",
    "DNS_TXT_QUERY",
    "DNS_HIGH_ENTROPY",
    "SMB_ADMIN_SHARE",
}

MEDIUM_VALUE_EVENTS = {
    "REDIRECT",
    "HTTP_POST",
    "HTTP_POST_UPLOAD",
    "HTTP_API",
    "SMB_AUTH",
    "SMB_ENUMERATION",
    "DNS_BURST",
}


# -------------------------------------------------
# Volume bucket helper (shared logic with matcher)
# -------------------------------------------------
def bucket_for_count(count):
    if count <= 0:
        return "none"
    if count <= 2:
        return "low"
    if count <= 10:
        return "medium"
    return "high"


# -------------------------------------------------
# Domain entropy helper
# -------------------------------------------------
def shannon_entropy(s):
    if not s:
        return 0.0

    counts = Counter(s)
    length = len(s)

    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)

    return entropy


# -------------------------------------------------
# Behavior extraction (per-packet event classification)
# -------------------------------------------------
def _extract_smb_path(packet, layers):
    """Best-effort SMB share/path string for semantic tagging."""
    for layer_name in ("smb2", "smb"):
        if layer_name not in layers:
            continue

        smb = getattr(packet, layer_name, None)
        if smb is None:
            continue

        for attr in ("path", "filename", "tree", "share"):
            if hasattr(smb, attr):
                value = getattr(smb, attr)
                if value:
                    return str(value).lower()

    return ""


def classify_packet(packet, layers):
    """
    Returns a list of behavioral event strings for a single packet.
    Multiple tags may be appended for the same packet (e.g. HTTP_POST +
    HTTP_POST_AUTH) without replacing the base event.
    """

    events = []
    primary = None

    # ---------------------
    # DNS
    # ---------------------
    if "dns" in layers:
        primary = "DNS_QUERY"

        if hasattr(packet.dns, "qry_name"):
            domain = str(packet.dns.qry_name)
            if shannon_entropy(domain) > DNS_HIGH_ENTROPY_THRESHOLD:
                events.append("DNS_HIGH_ENTROPY")

        if hasattr(packet.dns, "qry_type"):
            if str(packet.dns.qry_type) == "16":
                events.append("DNS_TXT_QUERY")

    # ---------------------
    # TLS
    # ---------------------
    elif "tls" in layers or "ssl" in layers:
        primary = "TLS_HANDSHAKE"

    # ---------------------
    # SMTP
    # ---------------------
    elif "smtp" in layers:
        primary = "SMTP"

    # ---------------------
    # SSH
    # ---------------------
    elif "ssh" in layers:
        primary = "SSH"

    # ---------------------
    # RDP
    # ---------------------
    elif "rdp" in layers:
        primary = "RDP"

    # ---------------------
    # SMB
    # ---------------------
    elif "smb" in layers or "smb2" in layers:
        primary = "SMB"

        smb_path = _extract_smb_path(packet, layers)
        if smb_path:
            if any(hint in smb_path for hint in SMB_ADMIN_SHARE_HINTS):
                events.append("SMB_ADMIN_SHARE")
            elif any(hint in smb_path for hint in SMB_ENUMERATION_HINTS):
                events.append("SMB_ENUMERATION")

        if "ntlmssp" in layers or "kerberos" in layers:
            events.append("SMB_AUTH")

    # ---------------------
    # FTP
    # ---------------------
    elif "ftp" in layers:
        primary = "FTP"

    # ---------------------
    # Email
    # ---------------------
    elif "imap" in layers or "pop" in layers:
        primary = "EMAIL_ACCESS"

    # ---------------------
    # HTTP
    # ---------------------
    elif "http" in layers:
        http = packet.http

        if hasattr(http, "request_method"):
            method = http.request_method.upper()

            if method == "GET":
                primary = "HTTP_GET"
            elif method == "POST":
                primary = "HTTP_POST"

        if hasattr(http, "response_code"):
            code = str(http.response_code)

            if code.startswith("3"):
                primary = "REDIRECT"

        if hasattr(http, "request_uri"):
            uri = http.request_uri.lower()

            for ext in DOWNLOAD_EXTENSIONS:
                if uri.endswith(ext):
                    primary = "FILE_DOWNLOAD"
                    break

            if any(k in uri for k in AUTH_KEYWORDS):
                events.append("HTTP_POST_AUTH")

            if any(k in uri for k in UPLOAD_KEYWORDS):
                events.append("HTTP_POST_UPLOAD")

            if any(k in uri for k in API_KEYWORDS):
                events.append("HTTP_API")

            if any(k in uri for k in C2_PATH_HINTS):
                events.append("HTTP_POST_C2")

        if hasattr(http, "content_type"):
            ctype = http.content_type.lower()

            if any(t in ctype for t in SUSPICIOUS_MIME_TYPES):
                events.append("HTTP_GET_PAYLOAD")

    # ---------------------
    # Authentication (standalone, non-SMB)
    # ---------------------
    if ("kerberos" in layers or "ntlmssp" in layers) and primary != "SMB":
        primary = "AUTH_ATTEMPT"

    if primary:
        events.insert(0, primary)

    return events


def extract_domain_name(packet, layers):
    """
    Pulls a domain/hostname string from DNS query, HTTP Host header,
    or TLS SNI, for entropy + diversity calculations.
    """

    try:
        if "dns" in layers and hasattr(packet.dns, "qry_name"):
            return packet.dns.qry_name

        if "http" in layers and hasattr(packet.http, "host"):
            return packet.http.host

        if ("tls" in layers or "ssl" in layers):
            tls_layer = packet.tls if "tls" in layers else packet.ssl
            if hasattr(tls_layer, "handshake_extensions_server_name"):
                return tls_layer.handshake_extensions_server_name

    except Exception:
        pass

    return None


def extract_dest_ip(packet):
    try:
        if hasattr(packet, "ip"):
            return packet.ip.dst
        if hasattr(packet, "ipv6"):
            return packet.ipv6.dst
    except Exception:
        pass

    return None


def compress_behavior(sequence, events):
    """
    Behavior-state compression.

    Collapses repetitive protocol noise into canonical state tokens.
    DNS, SMB, and HTTP each have dedicated rules that:
      - Promote the most significant sub-event to the state label
        (e.g. DNS_HIGH_ENTROPY wins over bare DNS_QUERY)
      - Suppress consecutive identical states (last-item check)
      - Allow re-entry after a context shift (different last state)

    All other protocols fall through to a generic consecutive-dedup rule.
    """
    if not events:
        return

    primary = events[0]

    # collapse repetitive DNS
    if primary == "DNS_QUERY":
        if sequence and sequence[-1] in {
            "DNS_QUERY",
            "DNS_HIGH_ENTROPY",
            "DNS_BURST"
        }:
            return

        if "DNS_HIGH_ENTROPY" in events:
            sequence.append("DNS_HIGH_ENTROPY")
        else:
            sequence.append("DNS_QUERY")

        return

    # collapse repetitive SMB
    if primary == "SMB":
        if "SMB_ADMIN_SHARE" in events:
            state = "SMB_ADMIN_SHARE"
        elif "SMB_AUTH" in events:
            state = "SMB_AUTH"
        else:
            state = "SMB"

        if sequence and sequence[-1] == state:
            return

        sequence.append(state)
        return

    # collapse repetitive HTTP
    if primary == "HTTP_POST":
        if "HTTP_POST_C2" in events:
            state = "HTTP_POST_C2"
        elif "HTTP_POST_AUTH" in events:
            state = "HTTP_POST_AUTH"
        else:
            state = "HTTP_POST"

        if sequence and sequence[-1] == state:
            return

        sequence.append(state)
        return

    # generic events: suppress consecutive duplicates only
    if not sequence or sequence[-1] != primary:
        sequence.append(primary)


def detect_dns_burst(dns_timestamps):
    """
    Returns True when many DNS queries occur within a short window,
    indicative of beaconing or DGA activity.
    """
    if len(dns_timestamps) < DNS_BURST_MIN_COUNT:
        return False

    sorted_ts = sorted(dns_timestamps)
    window_start = 0

    for window_end in range(len(sorted_ts)):
        while sorted_ts[window_end] - sorted_ts[window_start] > DNS_BURST_WINDOW_SEC:
            window_start += 1

        if window_end - window_start + 1 >= DNS_BURST_MIN_COUNT:
            return True

    return False


def build_transition_sequence(sequence):
    """
    Build a separate list of chain-transition tags
    (e.g. DNS_QUERY_TO_HTTP_POST) from the base event sequence.
    Returns a new list; does NOT mutate the original sequence.
    Transition events must never be mixed into the canonical
    behavior_sequence because they contaminate LCS scoring,
    weight distributions, and volume-bucket comparisons.
    """
    transitions = []

    for i in range(len(sequence) - 1):
        transitions.append(f"{sequence[i]}_TO_{sequence[i + 1]}")

    return transitions


# -------------------------------------------------
# Per-pcap feature extraction
# -------------------------------------------------
def extract_behavior_profile(pcap_path):
    """
    Extract a full feature profile from a single pcap:
      - behavior_sequence (deduplicated consecutive events)
      - raw_event_counts (for volume bucketing)
      - timestamps per destination IP (for beacon scoring)
      - domain names seen (for entropy)
      - destination IPs seen (for diversity)
    """

    if pyshark is None:
        raise RuntimeError(
            "PCAP extraction requires pyshark; install it in the active environment"
        )

    sequence = []

    raw_event_counts = Counter()
    ip_timestamps = defaultdict(list)
    dns_timestamps = []
    domains = []
    dest_ips = set()

    try:
        capture = pyshark.FileCapture(pcap_path, keep_packets=False)

        for packet in capture:
            try:
                layers = {layer.layer_name.lower() for layer in packet.layers}
                ts = None

                try:
                    ts = float(packet.sniff_timestamp)
                except Exception:
                    pass

                dest_ip = extract_dest_ip(packet)
                if dest_ip and ts is not None:
                    ip_timestamps[dest_ip].append(ts)
                    dest_ips.add(dest_ip)

                events = classify_packet(packet, layers)

                if events:
                    for event in events:
                        raw_event_counts[event] += 1

                    if "dns" in layers and ts is not None:
                        dns_timestamps.append(ts)

                    compress_behavior(sequence, events)

                domain = extract_domain_name(packet, layers)
                if domain:
                    domains.append(domain)

            except Exception:
                continue

        capture.close()

    except Exception as e:
        print(f"[!] Failed {pcap_path}: {e}")

    if detect_dns_burst(dns_timestamps):
        compress_behavior(sequence, ["DNS_BURST"])

    # Build transitions from the clean sequence BEFORE mixing them in.
    # Transitions are stored as a separate key and must NOT be appended
    # to `sequence` here; weight and volume-bucket calculations must
    # operate on canonical events only.
    transitions = build_transition_sequence(sequence)

    return {
        "sequence": sequence,
        "transitions": transitions,
        "raw_event_counts": raw_event_counts,
        "ip_timestamps": ip_timestamps,
        "domains": domains,
        "dest_ips": dest_ips,
    }


# -------------------------------------------------
# Beacon / periodicity scoring
# -------------------------------------------------
def _beacon_score_for_host(timestamps):
    """Beacon score for a single destination IP's inter-arrival times."""
    if len(timestamps) < 2:
        return 0.0

    sorted_ts = sorted(timestamps)
    intervals = [
        sorted_ts[i + 1] - sorted_ts[i] for i in range(len(sorted_ts) - 1)
    ]

    if len(intervals) < 2:
        return 0.0

    mean_interval = sum(intervals) / len(intervals)

    if mean_interval == 0:
        return 0.0

    variance = sum((x - mean_interval) ** 2 for x in intervals) / len(intervals)
    stddev = math.sqrt(variance)
    coeff_var = stddev / mean_interval

    return max(0.0, 1 - min(coeff_var, 1.0))


def compute_beacon_score(ip_timestamps):
    """
    Estimates how "beacon-like" the traffic is (0 = no periodicity,
    1 = highly periodic). Scored per destination IP; returns the
    best (max) score across hosts so C2 callbacks aren't diluted
    by unrelated traffic.
    """

    if not ip_timestamps:
        return 0.0

    best_beacon = max(
        _beacon_score_for_host(timestamps) for timestamps in ip_timestamps.values()
    )

    return round(best_beacon, 3)


# -------------------------------------------------
# Weight calculation (kept for backward-compatible
# distribution-shape comparisons)
# -------------------------------------------------
def build_weights(sequence):
    weights = defaultdict(float)
    total = len(sequence)

    if total == 0:
        return {}

    for event in sequence:
        if event in HIGH_VALUE_EVENTS:
            weights[event] += 2.0
        elif event in MEDIUM_VALUE_EVENTS:
            weights[event] += 1.5
        else:
            weights[event] += 1.0

    total_weight = sum(weights.values())

    return {k: round(v / total_weight, 3) for k, v in weights.items()}


# -------------------------------------------------
# Volume buckets from raw counts
# -------------------------------------------------
def build_volume_buckets(raw_event_counts):
    return {
        event: bucket_for_count(count) for event, count in raw_event_counts.items()
    }


# -------------------------------------------------
# Domain feature aggregation
# -------------------------------------------------
def build_domain_features(domains, dest_ips):
    if domains:
        entropies = [shannon_entropy(d) for d in domains]
        avg_entropy = round(sum(entropies) / len(entropies), 3)
    else:
        avg_entropy = 0.0

    return {
        "avg_domain_entropy": avg_entropy,
        "unique_dest_ips": len(dest_ips),
    }


# -------------------------------------------------
# Training profile aggregation
# -------------------------------------------------
def file_sha256(path, chunk_size=1024 * 1024):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_behavior(behavior):
    behavior = behavior.strip().upper()
    return BEHAVIOR_ALIASES.get(behavior, behavior)


def normalize_behavior_counts(counts):
    normalized = {}
    for behavior, count in counts.items():
        canonical = normalize_behavior(behavior)
        # Base and semantic HTTP tags can describe the same packet. Taking the
        # maximum avoids doubling the count when aliases collapse.
        normalized[canonical] = max(normalized.get(canonical, 0), count)
    return normalized


def infer_ttp_label(training_dir, pcap_path):
    relative = os.path.relpath(pcap_path, training_dir)
    match = re.search(r"T\d{4}(?:\.\d{3})?", relative, re.IGNORECASE)
    if match:
        return match.group(0).upper()

    parent = os.path.dirname(relative).split(os.sep)[0]
    if parent and parent != ".":
        return parent

    stem = os.path.splitext(os.path.basename(relative))[0]
    return stem.split("__", 1)[0]


def discover_training_pcaps(training_dir):
    samples = defaultdict(list)
    for root, _, filenames in os.walk(training_dir):
        for filename in sorted(filenames):
            path = os.path.join(root, filename)
            if os.path.splitext(filename)[1].lower() not in PCAP_EXTENSIONS:
                continue
            samples[infer_ttp_label(training_dir, path)].append(path)
    return dict(samples)


def aggregate_ttp_samples(ttp, samples, common_threshold=0.6):
    """Build one generalized profile from multiple extracted PCAP samples."""
    if not samples:
        raise ValueError(f"Cannot aggregate an empty sample set for {ttp}")
    if not 0 < common_threshold <= 1:
        raise ValueError("common_threshold must be in the range (0, 1]")

    sample_count = len(samples)
    behavior_frequency = Counter()
    transition_frequency = Counter()
    stage_frequency = Counter()
    stage_behaviors = defaultdict(set)
    count_totals = Counter()
    training_hashes = []
    training_files = []

    for sample in samples:
        sequence = [normalize_behavior(event) for event in sample["sequence"]]
        presence = set(sequence)
        counts = normalize_behavior_counts(sample["raw_event_counts"])
        presence.update(event for event, count in counts.items() if count > 0)
        transitions = {
            f"{sequence[index]}_TO_{sequence[index + 1]}"
            for index in range(len(sequence) - 1)
        }
        stages = {
            stage
            for behavior in presence
            for stage in BEHAVIOR_STAGES.get(behavior, ())
        }

        behavior_frequency.update(presence)
        transition_frequency.update(transitions)
        stage_frequency.update(stages)
        for behavior in presence:
            for stage in BEHAVIOR_STAGES.get(behavior, ()):
                stage_behaviors[stage].add(behavior)
        count_totals.update(counts)
        training_hashes.append(sample["sha256"])
        training_files.append(sample["source"])

    def is_common(frequency):
        return frequency / sample_count >= common_threshold

    common_behaviors = sorted(
        behavior for behavior, frequency in behavior_frequency.items()
        if is_common(frequency)
    )
    common_indicators = sorted(
        behavior for behavior in common_behaviors
        if behavior not in GENERIC_BEHAVIORS
    )
    common_transitions = sorted(
        transition for transition, frequency in transition_frequency.items()
        if is_common(frequency)
    )
    common_stages = sorted(
        stage for stage, frequency in stage_frequency.items()
        if is_common(frequency)
    )
    stages = {
        stage: sorted(stage_behaviors[stage])
        for stage in common_stages
    }
    average_counts = {
        behavior: round(count_totals[behavior] / sample_count, 3)
        for behavior in common_behaviors
    }

    return {
        "profile_version": 2,
        "profile_type": "aggregated_training",
        "sample_count": sample_count,
        "common_threshold": common_threshold,
        # No single training sequence is stored as the TTP definition.
        "behavior_sequence": [],
        "behavior_presence": common_behaviors,
        "common_indicators": common_indicators,
        "behavior_prevalence": {
            behavior: round(frequency / sample_count, 3)
            for behavior, frequency in sorted(behavior_frequency.items())
        },
        "behavior_counts": average_counts,
        "average_counts": average_counts,
        "stages": stages,
        "stage_coverage": {
            stage: round(stage_frequency[stage] / sample_count, 3)
            for stage in common_stages
        },
        "common_transitions": common_transitions,
        "transition_sequence": common_transitions,
        "transition_prevalence": {
            transition: round(frequency / sample_count, 3)
            for transition, frequency in sorted(transition_frequency.items())
        },
        "training_hashes": sorted(set(training_hashes)),
        "training_files": sorted(training_files),
    }


def extract_training_sample(training_dir, pcap_path):
    print(f"[*] Training sample: {os.path.relpath(pcap_path, training_dir)}")
    extracted = extract_behavior_profile(pcap_path)
    extracted["sha256"] = file_sha256(pcap_path)
    extracted["source"] = os.path.relpath(pcap_path, training_dir)
    return extracted


def build_behavior_profiles(
    training_dir=TRAINING_PCAP_DIR,
    output_file=OUTPUT_FILE,
):
    """
    Build one profile per PCAP file found directly under `training_dir`.

    Each .pcap / .pcapng file produces a single profile keyed by its
    stem (filename without extension).  No subdirectory structure is
    required, no minimum sample count is enforced, and no aggregation
    across multiple files is performed.
    """
    if not os.path.isdir(training_dir):
        raise FileNotFoundError(f"PCAP directory not found: {training_dir}")

    pcap_files = sorted(
        f for f in os.listdir(training_dir)
        if os.path.splitext(f)[1].lower() in PCAP_EXTENSIONS
    )

    if not pcap_files:
        raise ValueError(f"No PCAP files found in: {training_dir}")

    profiles = {}

    for filename in pcap_files:
        pcap_path = os.path.join(training_dir, filename)
        profile_key = os.path.splitext(filename)[0]

        print(f"[*] Processing {filename}")

        extracted = extract_behavior_profile(pcap_path)

        sequence    = extracted["sequence"]
        transitions = extracted["transitions"]
        raw_counts  = extracted["raw_event_counts"]

        profile = {
            "behavior_sequence":  sequence,
            "transition_sequence": transitions,
            "weights":            build_weights(sequence),
            "volume_buckets":     build_volume_buckets(raw_counts),
            "raw_event_counts":   dict(raw_counts),
            "behavior_counts":    normalize_behavior_counts(dict(raw_counts)),
            "beacon_score":       compute_beacon_score(extracted["ip_timestamps"]),
        }

        profile.update(
            build_domain_features(extracted["domains"], extracted["dest_ips"])
        )

        profiles[profile_key] = profile
        print(f"[+] {profile_key}: profile built")

    with open(output_file, "w", encoding="utf-8") as destination:
        json.dump(profiles, destination, indent=4)

    print(f"\n[\u2713] Saved profiles to {output_file}")
    return profiles


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Build one TTP profile per PCAP file found directly under"
            " the specified directory.  No subdirectories or minimum"
            " sample counts are required."
        )
    )
    parser.add_argument(
        "--training-dir",
        default=TRAINING_PCAP_DIR,
        help="Directory containing .pcap / .pcapng files (default: %(default)s).",
    )
    parser.add_argument(
        "--output",
        default=OUTPUT_FILE,
        help="Output JSON file (default: %(default)s).",
    )
    return parser


if __name__ == "__main__":
    try:
        asyncio.get_event_loop()
    except RuntimeError:
        asyncio.set_event_loop(asyncio.new_event_loop())
    arguments = build_parser().parse_args()
    build_behavior_profiles(
        training_dir=arguments.training_dir,
        output_file=arguments.output,
    )