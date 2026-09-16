"""AATS readiness and proposed Trust API command-line client."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .readiness import TEMPLATE, assess
from .trust import TrustClient, TrustError


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mc1")
    first = parser.add_subparsers(dest="product", required=True)
    trust = first.add_parser("trust")
    commands = trust.add_subparsers(dest="command", required=True)
    for command in ("check", "scan"):
        sub = commands.add_parser(command)
        sub.add_argument("--file", default="aats.json")
        sub.add_argument("--json", action="store_true")
    init = commands.add_parser("init")
    init.add_argument("--output", default="aats.json")
    verify = commands.add_parser("verify")
    verify.add_argument("--agent-id", required=True)
    verify.add_argument("--action", required=True)
    verify.add_argument("--resource", required=True)
    verify.add_argument("--policy", default="enterprise")
    monitor = commands.add_parser("monitor")
    monitor.add_argument("--agent-id", required=True)
    monitor.add_argument("--interval", type=float, default=30)
    monitor.add_argument("--count", type=int, default=0, help="Checks to run; 0 monitors until interrupted")
    commands.add_parser("certify")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "init":
            output = Path(args.output)
            with output.open("x", encoding="utf-8") as stream:
                json.dump(TEMPLATE, stream, indent=2)
                stream.write("\n")
            print(f"Created {output}; replace example values and attach actual evidence.")
            return 0
        if args.command in ("check", "scan"):
            report = assess(json.loads(Path(args.file).read_text(encoding="utf-8")))
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(f"AATS manifest subset: {report['score']}/100 — {'PASS' if report['passed'] else 'FAIL'} ({report['evaluated_controls']} of {report['standard_controls']} domains evaluated)")
                for check in report["checks"]:
                    print(f"{'PASS' if check['passed'] else 'FAIL'}  {check['control']}")
                    if not check["passed"]:
                        print(f"      Recommended: {check['detail']}")
                print(report["note"])
            return 0 if report["passed"] else 1
        if args.command == "certify":
            print("Certification requires independent assessment and an authorized issuer. This CLI only checks readiness.")
            return 2
        client = TrustClient.from_env()
        if args.command == "verify":
            print(json.dumps(client.verify(agent_id=args.agent_id, action=args.action, resource=args.resource, policy=args.policy), indent=2))
            return 0
        if args.interval <= 0 or args.count < 0:
            raise ValueError("interval must be positive and count cannot be negative")
        index = 0
        while args.count == 0 or index < args.count:
            state = client.agent(args.agent_id)
            print(json.dumps(state))
            if state.get("aats_status", "").upper() != "ACTIVE":
                return 1
            index += 1
            if args.count == 0 or index < args.count:
                time.sleep(args.interval)
        return 0
    except (OSError, ValueError, KeyError, TrustError, json.JSONDecodeError) as exc:
        print(f"MC-1 Trust error: {exc}", file=sys.stderr)
        return 2


def aats_main() -> int:
    return main(["trust", *sys.argv[1:]])


if __name__ == "__main__":
    raise SystemExit(main())
