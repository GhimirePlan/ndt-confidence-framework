from pathlib import Path
from src.intent_library import load_intent_suite
from src.twin_builder import NetworkEvidence, TwinVerifier
from src.verification_core import ProbeObservation, VerificationCore

evidence = NetworkEvidence.model_validate_json(Path("examples/thapathali_complex.json").read_text())
suite = load_intent_suite("examples/thapathali_intents.json")
core = VerificationCore(TwinVerifier())
report = core.evaluate_suite("dist/batfish_snapshot", suite, evidence)
results = {r.intent_id: r for r in report.results}

cases = [  # (intent, probe type, destination, what the "lab" observed)
    ("INT-001", "icmp", "10.0.20.10", "TIMEOUT"),      # lab blocks too   -> agreement
    ("INT-001", "icmp", "10.0.20.10", "DELIVERED"),    # lab lets it in   -> SECURITY_LEAK
    ("INT-002", "tcp_syn", "10.0.30.10", "DELIVERED"), # lab delivers     -> agreement
    ("INT-002", "tcp_syn", "10.0.30.10", "TIMEOUT"),   # lab drops it     -> SILENT_BLACKHOLE
]
for intent_id, kind, dst, observed in cases:
    observation = ProbeObservation(
        probe_id=f"demo-{intent_id}-{observed}", intent_id=intent_id, source_node="Student-Lab-PC",
        destination_ip=dst, probe_type=kind, observed_disposition=observed,
        timestamp="2026-10-31T16:00:00+05:45", source="mock",
    )
    event = core.check_mismatch(results[intent_id], observation)
    status = f"MISMATCH ({event.mismatch_type})" if event.mismatch_detected else "AGREEMENT"
    print(f"{event.intent_id}  theory={event.theoretical_disposition:<9} observed={event.observed_disposition:<9} {status}")
    if event.mismatch_detected:
        print(f"    cause: {event.suspected_cause}")
        print(f"    cone : {event.dependency_cone}")
