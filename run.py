import argparse
import sys

from reconforge.main import main


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run.py",
        description="ReconForge - Automated Attack Surface Discovery & Vulnerability Intelligence Framework",
    )
    parser.add_argument("target", help="Target domain (e.g., example.com)")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run offline deterministic simulation (no external network/binaries required)",
    )
    parser.add_argument(
        "--no-sarif",
        action="store_true",
        help="Skip SARIF 2.1.0 report generation",
    )
    return parser


def cli(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    target = args.target.strip()
    if not target:
        parser.error("Target domain cannot be empty.")
    main(target, demo=args.demo, export_sarif=not args.no_sarif)


if __name__ == "__main__":
    cli(sys.argv[1:])
