import json
import argparse
import hashlib
import os
from collections import Counter, defaultdict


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

# Technique knowledge is used only to rank indicators already present in a
# profile. It never invents expected behavior that was absent from training.
TTP_INDICATOR_HINTS = {
    "T1210": {"SMB", "SMB_ADMIN_SHARE", "AUTH_ATTEMPT"},
    "T1021.002": {"SMB", "SMB_ADMIN_SHARE", "SMB_AUTH"},
    "T1071": {"HTTP_POST_C2", "DNS_HIGH_ENTROPY", "DNS_BURST"},
    "T1071.001": {"HTTP_POST_C2", "HTTP_GET"},
    "T1071.004": {"DNS_HIGH_ENTROPY", "DNS_TXT_QUERY", "DNS_BURST"},
    "T1048": {"HTTP_POST_UPLOAD", "FTP", "DNS_TXT_QUERY"},
    "T1041": {"HTTP_POST_C2", "HTTP_POST_UPLOAD"},
    "T1110": {"AUTH_ATTEMPT", "SMB_AUTH"},
    "T1133": {"RDP", "SSH", "AUTH_ATTEMPT"},
}


def normalize_behavior(behavior):
    if not isinstance(behavior, str):
        return behavior
    behavior = behavior.strip().upper()
    return BEHAVIOR_ALIASES.get(behavior, behavior)


def normalize_sequence(sequence):
    return [
        normalize_behavior(event)
        for event in sequence or []
        if isinstance(event, str) and "_TO_" not in event
    ]


def normalize_counts(counts):
    """Canonicalize count keys without double-counting base/rich aliases."""
    normalized = {}
    for behavior, value in (counts or {}).items():
        canonical = normalize_behavior(behavior)
        try:
            count = max(0.0, float(value))
        except (TypeError, ValueError):
            continue
        # The extractor can emit HTTP_POST and HTTP_POST_C2 for one packet.
        # max preserves the packet scale when both collapse to one behavior.
        normalized[canonical] = max(normalized.get(canonical, 0.0), count)
    return normalized


def normalize_transition(transition):
    if not isinstance(transition, str) or "_TO_" not in transition:
        return transition
    source, destination = transition.split("_TO_", 1)
    return f"{normalize_behavior(source)}_TO_{normalize_behavior(destination)}"


def transitions_for_sequence(sequence):
    return {
        f"{sequence[index]}_TO_{sequence[index + 1]}"
        for index in range(len(sequence) - 1)
    }


def file_sha256(path, chunk_size=1024 * 1024):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def stages_for_behaviors(behaviors):
    stages = defaultdict(list)
    for behavior in sorted(set(behaviors)):
        for stage in BEHAVIOR_STAGES.get(behavior, ()):
            stages[stage].append(behavior)
    return dict(stages)


class TTPNetworkConfidenceMatcher:
    """Behavior-centric classifier for generalized, training-only profiles."""

    def __init__(self, profile_file, tie_margin=0.05):
        with open(profile_file, "r", encoding="utf-8") as f:
            profiles = json.load(f)

        if not isinstance(profiles, dict):
            raise ValueError("TTP profile file must contain an object keyed by TTP")

        self.tie_margin = tie_margin
        self.ttp_profiles = self._prepare_profiles(profiles)
        self.training_hashes = {
            digest
            for profile in self.ttp_profiles.values()
            for digest in profile.get("training_hashes", [])
        }

    @staticmethod
    def _profile_sequence(profile):
        return normalize_sequence(
            profile.get("behavior_sequence", profile.get("sequence", []))
        )

    @staticmethod
    def _aggregate_signature_profiles(entries):
        """Convert the rule builder's list-of-signatures schema to one profile."""
        sequence = []
        presence = set()
        counts = defaultdict(float)
        indicators = set()
        stages = defaultdict(set)

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            nested_sequence = entry.get("scoring_sequence") or entry.get("sequence", [])
            for stage_events in nested_sequence:
                if isinstance(stage_events, str):
                    sequence.append(stage_events)
                else:
                    sequence.extend(stage_events)

            presence.update(entry.get("behavior_presence", []))
            indicators.update(entry.get("key_indicators", []))
            for event, count in normalize_counts(entry.get("behavior_counts", {})).items():
                counts[event] += count
            for stage, events in entry.get("stages", {}).items():
                stages[stage].update(events)

        return {
            "behavior_sequence": sequence,
            "behavior_presence": sorted(presence),
            "behavior_counts": dict(counts),
            "key_indicators": sorted(indicators),
            "stages": {
                stage: sorted(events) for stage, events in stages.items()
            },
            "common_transitions": [],
            "training_hashes": [],
        }

    def _prepare_profiles(self, profiles):
        prepared = {}

        for ttp, profile in profiles.items():
            if isinstance(profile, list):
                profile = self._aggregate_signature_profiles(profile)
            elif not isinstance(profile, dict):
                raise ValueError(
                    f"Profile {ttp} must be an object or signature list"
                )

            profile = dict(profile)
            sequence = self._profile_sequence(profile)
            counts = normalize_counts(
                profile.get("behavior_counts")
                or profile.get("raw_event_counts")
                or Counter(sequence)
            )
            if "behavior_presence" in profile:
                # Aggregated profiles declare common presence explicitly;
                # uncommon count keys must not expand the TTP definition.
                presence = {
                    normalize_behavior(event)
                    for event in profile.get("behavior_presence", [])
                    if isinstance(event, str)
                }
            else:
                presence = set(sequence)
                presence.update(event for event, count in counts.items() if count > 0)

            raw_stages = profile.get("stages") or profile.get("stage_profile") or {}
            stages = {
                stage: sorted({normalize_behavior(event) for event in events})
                for stage, events in raw_stages.items()
                if events
            }
            if not stages:
                stages = stages_for_behaviors(presence)

            transitions = {
                normalize_transition(transition)
                for transition in (
                    profile.get("common_transitions")
                    or profile.get("transition_sequence")
                    or []
                )
                if isinstance(transition, str) and "_TO_" in transition
            }

            profile["behavior_sequence"] = sequence
            profile["behavior_presence"] = sorted(presence)
            profile["behavior_counts"] = counts
            profile["stages"] = stages
            profile["common_transitions"] = sorted(transitions)
            prepared[ttp] = profile

        frequency = Counter()
        for profile in prepared.values():
            frequency.update(profile["behavior_presence"])

        total_ttps = max(len(prepared), 1)
        for ttp, profile in prepared.items():
            supplied = {
                normalize_behavior(event)
                for event in profile.get("key_indicators", [])
                if isinstance(event, str)
            }
            supplied -= GENERIC_BEHAVIORS
            supplied &= set(profile["behavior_presence"])
            if supplied:
                profile["key_indicators"] = sorted(supplied)
                continue

            hints = TTP_INDICATOR_HINTS.get(ttp, set())
            candidates = [
                event
                for event in profile["behavior_presence"]
                if event not in GENERIC_BEHAVIORS
            ]

            def rank(event):
                rarity = 1.0 - (frequency[event] / total_ttps)
                return (
                    event in hints,
                    event in HIGH_SIGNIFICANCE_BEHAVIORS,
                    rarity,
                    event,
                )

            selected = [
                event
                for event in candidates
                if event in hints
                or event in HIGH_SIGNIFICANCE_BEHAVIORS
                or frequency[event] <= max(1, total_ttps // 4)
            ]
            if not selected and candidates:
                selected = [max(candidates, key=rank)]
            profile["key_indicators"] = sorted(
                set(selected), key=rank, reverse=True
            )[:8]

        return prepared

    @staticmethod
    def behavior_presence_score(observed_set, expected_set):
        if not expected_set:
            return 0.0
        return len(observed_set & expected_set) / len(expected_set)

    @staticmethod
    def indicator_score(key_indicators, observed_set):
        return (
            len(set(key_indicators) & observed_set) / len(set(key_indicators))
            if key_indicators else 0.0
        )

    @staticmethod
    def count_similarity(expected_counts, observed_counts):
        """Mean symmetric min/max count similarity over expected behaviors."""
        similarities = []
        for event, expected in expected_counts.items():
            if expected <= 0:
                continue
            observed = observed_counts.get(event, 0.0)
            similarities.append(min(observed, expected) / max(observed, expected))
        return sum(similarities) / len(similarities) if similarities else 0.0

    @staticmethod
    def stage_similarity(stage_profile, observed_set):
        """Fraction of expected stages covered by at least one behavior."""
        expected_stages = [set(events) for events in stage_profile.values() if events]
        if not expected_stages:
            return 0.0
        covered = sum(bool(events & observed_set) for events in expected_stages)
        return covered / len(expected_stages)

    @staticmethod
    def transition_similarity(observed_transitions, expected_transitions):
        """Coverage of transitions common across the TTP's training samples."""
        if not expected_transitions:
            return 0.0
        return len(observed_transitions & expected_transitions) / len(expected_transitions)

    @staticmethod
    def sequence_similarity(observed, expected):
        if not observed or not expected:
            return 0.0, []

        previous = [0] * (len(expected) + 1)
        paths = [[0] * (len(expected) + 1) for _ in range(len(observed) + 1)]
        for i, observed_event in enumerate(observed, 1):
            current = [0]
            for j, expected_event in enumerate(expected, 1):
                if observed_event == expected_event:
                    current.append(previous[j - 1] + 1)
                else:
                    current.append(max(previous[j], current[j - 1]))
                paths[i][j] = current[j]
            previous = current

        matched = []
        i, j = len(observed), len(expected)
        while i and j:
            if observed[i - 1] == expected[j - 1]:
                matched.append(observed[i - 1])
                i -= 1
                j -= 1
            elif paths[i - 1][j] >= paths[i][j - 1]:
                i -= 1
            else:
                j -= 1
        matched.reverse()
        return paths[-1][-1] / len(expected), matched

    def calculate_confidence(
        self, observed, top_k=5, debug=False, include_zero=False
    ):
        if isinstance(observed, list):
            observed = {"behavior_sequence": observed}
        if not isinstance(observed, dict):
            raise TypeError("observed must be a behavior list or profile object")

        observed_sequence = normalize_sequence(
            observed.get("behavior_sequence", observed.get("sequence", []))
        )
        observed_counts = normalize_counts(
            observed.get("behavior_counts")
            or observed.get("raw_event_counts")
            or Counter(observed_sequence)
        )
        observed_set = {
            normalize_behavior(event)
            for event in observed.get("behavior_presence", [])
            if isinstance(event, str)
        }
        observed_set.update(observed_sequence)
        observed_set.update(event for event, count in observed_counts.items() if count > 0)
        observed_transitions = {
            normalize_transition(transition)
            for transition in observed.get("transition_sequence", [])
            if isinstance(transition, str) and "_TO_" in transition
        }
        if not observed_transitions:
            observed_transitions = transitions_for_sequence(observed_sequence)

        results = []
        for ttp, profile in self.ttp_profiles.items():
            expected_sequence = profile["behavior_sequence"]
            expected_set = set(profile["behavior_presence"])
            expected_counts = profile["behavior_counts"]
            indicators = profile["key_indicators"]
            stages = profile["stages"]
            expected_transitions = set(profile["common_transitions"])

            presence_score = self.behavior_presence_score(observed_set, expected_set)
            indicator_score = self.indicator_score(indicators, observed_set)
            count_score = self.count_similarity(expected_counts, observed_counts)
            stage_score = self.stage_similarity(stages, observed_set)
            if expected_transitions:
                sequence_score = self.transition_similarity(
                    observed_transitions, expected_transitions
                )
                sequence_matches = sorted(
                    observed_transitions & expected_transitions
                )
            else:
                sequence_score, sequence_matches = self.sequence_similarity(
                    observed_sequence, expected_sequence
                )

            if not include_zero and not any(
                (indicator_score, presence_score, count_score, stage_score, sequence_score)
            ):
                continue

            confidence = (
                0.40 * indicator_score
                + 0.30 * presence_score
                + 0.20 * stage_score
                + 0.05 * count_score
                + 0.05 * sequence_score
            )
            matched_indicators = sorted(set(indicators) & observed_set)
            missing_indicators = sorted(set(indicators) - observed_set)
            matched_behaviors = sorted(expected_set & observed_set)

            result = {
                "ttp": ttp,
                "confidence": round(min(confidence, 1.0), 3),
                "indicator_score": round(indicator_score, 3),
                "count_similarity": round(count_score, 3),
                "stage_score": round(stage_score, 3),
                "stage_similarity": round(stage_score, 3),
                "presence_score": round(presence_score, 3),
                "sequence_score": round(sequence_score, 3),
                "matched_indicators": matched_indicators,
                "missing_indicators": missing_indicators,
                "matched_behaviors": matched_behaviors,
                "missing_behaviors": sorted(expected_set - observed_set),
                "sequence_matches": sequence_matches,
                "observed_counts": dict(sorted(observed_counts.items())),
                "expected_counts": dict(sorted(expected_counts.items())),
            }
            results.append(result)

            if debug:
                print("\n-------------------")
                print("TTP:", ttp)
                print("Indicator Score:", result["indicator_score"])
                print("Count Similarity:", result["count_similarity"])
                print("Stage Score:", result["stage_score"])
                print("Presence Score:", result["presence_score"])
                print("Sequence Score:", result["sequence_score"])
                print("Final Confidence:", result["confidence"])
                print("Matched Indicators:", matched_indicators)
                print("Missing Indicators:", missing_indicators)
                print("Observed Counts:", result["observed_counts"])
                print("Expected Counts:", result["expected_counts"])

        results.sort(key=lambda result: result["confidence"], reverse=True)
        ranked = self._disambiguate(results)
        return ranked if top_k is None else ranked[:top_k]

    def is_training_sample(self, pcap_path):
        digest = file_sha256(pcap_path)
        return digest in self.training_hashes, digest

    def evaluate_pcap(self, pcap_path, all_profiles=False, debug=False):
        """Extract and score a PCAP against the loaded single-sample profiles."""
        from pcap_behavior_extractor import extract_behavior_profile

        extracted = extract_behavior_profile(pcap_path)
        observed = {
            "behavior_sequence": extracted["sequence"],
            "transition_sequence": extracted["transitions"],
            "raw_event_counts": dict(extracted["raw_event_counts"]),
        }
        results = self.calculate_confidence(
            observed,
            top_k=None if all_profiles else 2,
            debug=debug,
            include_zero=True,
        )
        return {
            "pcap": pcap_path,
            "results": results,
        }

    def _disambiguate(self, results):
        if len(results) < 2:
            return results
        top_confidence = results[0]["confidence"]
        tied = [
            result
            for result in results
            if top_confidence - result["confidence"] <= self.tie_margin
        ]
        if len(tied) < 2:
            return results
        remainder = [result for result in results if result not in tied]
        tied.sort(
            key=lambda result: (
                result["confidence"],
                result["indicator_score"],
                result["stage_score"],
                result["presence_score"],
                result["count_similarity"],
            ),
            reverse=True,
        )
        return tied + remainder


def print_ranking_table(results):
    headers = (
        "Rank", "TTP", "Confidence", "Indicator", "Presence", "Stage", "Count", "Transition"
    )
    rows = [
        (
            str(index),
            result["ttp"],
            f"{result['confidence']:.3f}",
            f"{result['indicator_score']:.3f}",
            f"{result['presence_score']:.3f}",
            f"{result['stage_score']:.3f}",
            f"{result['count_similarity']:.3f}",
            f"{result['sequence_score']:.3f}",
        )
        for index, result in enumerate(results, 1)
    ]
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in rows))
        for index in range(len(headers))
    ]
    print("  ".join(value.ljust(widths[index]) for index, value in enumerate(headers)))
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print("  ".join(value.ljust(widths[index]) for index, value in enumerate(row)))


def print_evaluation(report, show_all=False):
    if report is None:
        return
    results = report["results"]
    print(f"\nTest PCAP: {report['pcap']}")
    if not results:
        print("Top predicted TTP: none")
        return

    top = results[0]
    runner_up = results[1] if len(results) > 1 else None
    gap = top["confidence"] - runner_up["confidence"] if runner_up else top["confidence"]
    print(f"Top predicted TTP: {top['ttp']} ({top['confidence']:.3f})")
    if runner_up:
        print(f"Runner-up TTP: {runner_up['ttp']} ({runner_up['confidence']:.3f})")
    else:
        print("Runner-up TTP: none")
    print(f"Confidence gap: {gap:.3f}")
    print("Matched indicators:", top["matched_indicators"])
    print("Missing indicators:", top["missing_indicators"])

    if show_all:
        print("\nAll-vs-all ranking:")
        print_ranking_table(results)


def discover_test_pcaps(test_dir):
    paths = []
    for root, _, filenames in os.walk(test_dir):
        for filename in filenames:
            if os.path.splitext(filename)[1].lower() in {".pcap", ".pcapng"}:
                paths.append(os.path.join(root, filename))
    return sorted(paths)


DOWNLOADS_DIR = "./Downloads"
PCAP_EXTENSIONS = {".pcap", ".pcapng"}


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Score PCAPs against single-sample per-file TTP profiles. "
            "When run with no arguments, scores all PCAPs in ./Downloads "
            "using pcap_behavior_profiles.json."
        )
    )
    parser.add_argument(
        "--profiles",
        default="pcap_behavior_profiles.json",
        help="Profile JSON produced by pcap_behavior_extractor (default: %(default)s).",
    )
    parser.add_argument(
        "--test-pcap",
        default=None,
        help="Score a single PCAP file.",
    )
    parser.add_argument(
        "--test-dir",
        default=None,
        help="Score all PCAPs found under this directory.",
    )
    parser.add_argument(
        "--all-vs-all",
        action="store_true",
        help="Print every TTP candidate rather than only the top two.",
    )
    parser.add_argument("--debug", action="store_true")
    return parser


if __name__ == "__main__":
    arguments = build_parser().parse_args()

    if arguments.test_pcap:
        test_pcaps = [arguments.test_pcap]
    elif arguments.test_dir:
        test_pcaps = discover_test_pcaps(arguments.test_dir)
    else:
        # Default: score every PCAP directly under ./Downloads
        test_pcaps = sorted(
            os.path.join(DOWNLOADS_DIR, f)
            for f in os.listdir(DOWNLOADS_DIR)
            if os.path.splitext(f)[1].lower() in PCAP_EXTENSIONS
        ) if os.path.isdir(DOWNLOADS_DIR) else []

    if not test_pcaps:
        raise SystemExit(
            "No PCAPs found. Supply --test-pcap, --test-dir, or place "
            f".pcap/.pcapng files in {DOWNLOADS_DIR}."
        )

    matcher = TTPNetworkConfidenceMatcher(arguments.profiles)

    for test_pcap in test_pcaps:
        print_evaluation(
            matcher.evaluate_pcap(
                test_pcap,
                all_profiles=arguments.all_vs_all,
                debug=arguments.debug,
            ),
            show_all=arguments.all_vs_all,
        )