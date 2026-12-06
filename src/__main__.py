import argparse
import json
from pathlib import Path
import subprocess
import sys
from src.policy import Policy
from src.runner import audit_jsonl, benchmark
from src.scenarios import CASES, scenario

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description="Voice agent safety audit")
    parser.add_argument("command", choices=["demo", "audit", "benchmark", "test"])
    parser.add_argument("--policy", type=Path, default=ROOT / "src/default_policy.json")
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "tests/output")
    parser.add_argument("--calls", type=int, default=100000)
    parser.add_argument("--seed", type=int, default=17)
    args = parser.parse_args()
    if args.command in ("test", "demo"):
        subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=ROOT, check=True)
        if args.command == "test":
            return 0
    policy = Policy.load(args.policy)
    args.output.mkdir(parents=True, exist_ok=True)
    if args.command == "demo":
        source = args.output / "sample_calls.jsonl"
        source.write_text("".join(json.dumps(scenario(name, i, args.seed)) + "\n" for i, (name, _, _) in enumerate(CASES)), encoding="utf-8")
        print("Sample audit:", json.dumps(audit_jsonl(source, args.output / "audit.jsonl", policy)))
    elif args.command == "audit":
        if args.input is None:
            parser.error("audit requires --input")
        if args.input.resolve() == (args.output / "audit.jsonl").resolve():
            parser.error("input and report paths must differ")
        counts = audit_jsonl(args.input, args.output / "audit.jsonl", policy)
        print(json.dumps(counts, indent=2))
        return 2 if counts.get("FAIL", 0) or counts.get("INCOMPLETE", 0) else 0
    if args.command in ("demo", "benchmark"):
        if args.calls < 1:
            parser.error("--calls must be positive")
        report = benchmark(policy, args.calls, args.seed)
        (args.output / "benchmark.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
        if report["exact_status_accuracy"] != 1 or report["expected_code_recall"] != 1:
            return 2
    print(f"Reports: {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
