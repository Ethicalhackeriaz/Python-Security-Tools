import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from .common import authorized_parser


def generate_report(title: str, findings: list[dict]) -> dict:
    return {
        "title": title,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "finding_count": len(findings),
        "findings": findings,
    }


def main() -> None:
    parser = authorized_parser("Create a JSON assessment report from a JSON findings list.")
    parser.add_argument("findings", type=Path)
    parser.add_argument("--title", default="Authorized Security Assessment")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        findings = json.loads(args.findings.read_text(encoding="utf-8"))
        if not isinstance(findings, list):
            raise ValueError("Findings JSON must be an array.")
        report = generate_report(args.title, findings)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise SystemExit(f"Report generation failed: {exc}")
    rendered = json.dumps(report, indent=2)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
        print(f"Wrote report: {args.output}")
    else:
        print(rendered)


if __name__ == "__main__":
    main()
