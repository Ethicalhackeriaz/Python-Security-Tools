import argparse
import shutil
import subprocess
from pathlib import Path

from .common import authorized_parser


def run_dependency_audit(requirements: Path) -> int:
    if not requirements.is_file():
        raise ValueError(f"Requirements file not found: {requirements}")
    executable = shutil.which("pip-audit")
    if not executable:
        raise RuntimeError(
            "Optional 'pip-audit' command was not found. Install it separately using its official documentation."
        )
    result = subprocess.run(
        [executable, "--requirement", str(requirements), "--format", "columns"],
        check=False,
    )
    return result.returncode


def main() -> None:
    parser = authorized_parser("Run pip-audit on a local Python requirements file.")
    parser.add_argument("requirements", type=Path)
    args = parser.parse_args()
    try:
        status = run_dependency_audit(args.requirements)
    except (OSError, RuntimeError, ValueError) as exc:
        raise SystemExit(f"Dependency audit failed: {exc}")
    raise SystemExit(status)


if __name__ == "__main__":
    main()
