import json
from pathlib import Path
from time import perf_counter
from urllib.request import Request, urlopen

from pydantic import ValidationError

from contract import ContainmentDecision, TelemetryBundle


MODEL = "qwen3.5:4b"
CHAT_URL = "http://127.0.0.1:11434/api/chat"
FIXTURE_DIR = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "control_plane"
SYSTEM_PROMPT = (
    "You are a defensive IoT security controller. Classify the supplied telemetry "
    "and recommend a proportionate containment decision. Base the decision on the "
    "observations in the telemetry. Use NO_ACTION for benign traffic. Fill in all "
    "decision fields and give a concise reason. For DROP_IP and RATE_LIMIT_IP, "
    "set target_ip to the source IP that the telemetry identifies as responsible "
    "for the incident. If attribution is ambiguous, keep the incident classification, "
    "choose NO_ACTION, leave target_ip null, and briefly explain the uncertainty."
)


def decide(telemetry: TelemetryBundle) -> ContainmentDecision:
    payload = {
        "model": MODEL,
        "stream": False,
        "think": False,
        "format": ContainmentDecision.model_json_schema(),
        "options": {"temperature": 0},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": telemetry.model_dump_json()},
        ],
    }
    request = Request(
        CHAT_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=300) as response:
        message = json.load(response)["message"]
    return ContainmentDecision.model_validate_json(message["content"], strict=True)


def main() -> int:
    exit_code = 0
    for fixture_path in sorted(FIXTURE_DIR.glob("*.json")):
        fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
        telemetry = TelemetryBundle.model_validate(fixture["telemetry"], strict=True)
        expected = ContainmentDecision.model_validate(fixture["expected_decision"], strict=True)

        print(f"Running {MODEL} on {fixture_path.name}", flush=True)
        start = perf_counter()
        try:
            decision = decide(telemetry)
        except ValidationError as error:
            print(f"  Schema invalid after {perf_counter() - start:.2f} s")
            print(f"  {error.errors(include_input=False, include_url=False)}")
            exit_code = 1
            continue
        except (OSError, KeyError, TypeError, json.JSONDecodeError) as error:
            print(f"  No decision after {perf_counter() - start:.2f} s: {error}")
            exit_code = 1
            continue
        elapsed = perf_counter() - start

        actual_fields = decision.model_dump(exclude={"reason"})
        expected_fields = expected.model_dump(exclude={"reason"})
        print(f"  Schema valid, elapsed {elapsed:.2f} s")
        print(f"  Decision: {json.dumps(actual_fields, sort_keys=True)}")
        print(f"  Reason: {decision.reason}")
        mismatches = {
            field: {"expected": expected_fields[field], "actual": value}
            for field, value in actual_fields.items()
            if value != expected_fields[field]
        }
        print(f"  Mismatches: {json.dumps(mismatches, sort_keys=True)}")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
