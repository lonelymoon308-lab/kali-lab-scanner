import argparse
import sys
import time
from pathlib import Path

from .report import write_csv, write_html, write_json, write_markdown
from .scanner import make_report, scan_nmap, scan_socket
from .validate import ValidationError, parse_ports, resolve_target


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan authorized private lab targets only."
    )
    parser.add_argument("-t", "--target", action="append", required=True,
                        help="Private IP, CIDR, or lab hostname (repeatable)")
    parser.add_argument("-p", "--ports", default="22,80,443",
                        help="Port list/ranges, for example 22,80,443 or 1-1024")
    parser.add_argument("--timeout", type=float, default=0.5,
                        help="Connection timeout in seconds (default: 0.5)")
    parser.add_argument("--workers", type=int, default=100,
                        help="Maximum concurrent probes (default: 100)")
    parser.add_argument("--mode", choices=("socket", "nmap"), default="socket")
    parser.add_argument("--banner", action="store_true",
                        help="Read a small banner from open socket ports")
    parser.add_argument("--nmap-args", default="",
                        help="Extra arguments passed to nmap in nmap mode")
    parser.add_argument("-o", "--output", type=Path, default=Path("scan-report.json"),
                        help="Output path; extension decides format")
    parser.add_argument("--format", choices=("json", "csv", "md", "html"),
                        help="Explicit output format")
    return parser


def detect_format(path: Path, explicit: str | None) -> str:
    if explicit:
        return explicit
    suffix = path.suffix.lower()
    return {".json": "json", ".csv": "csv", ".md": "md", ".html": "html"}.get(suffix, "json")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.timeout <= 0 or args.timeout > 10:
        print("Error: timeout must be greater than 0 and at most 10 seconds", file=sys.stderr)
        return 2
    if args.workers < 1 or args.workers > 500:
        print("Error: workers must be between 1 and 500", file=sys.stderr)
        return 2

    try:
        ports = parse_ports(args.ports)
        addresses = []
        for target in args.target:
            for address in resolve_target(target):
                if address not in addresses:
                    addresses.append(address)
        if len(addresses) > 4096:
            raise ValidationError("At most 4096 addresses may be scanned")
    except (ValidationError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(f"Scanning {len(addresses)} lab address(es) on {len(ports)} port(s)...")
    started = time.monotonic()
    try:
        if args.mode == "nmap":
            extra_args = args.nmap_args.split() if args.nmap_args else []
            results = scan_nmap(addresses, ports, args.timeout, extra_args)
        else:
            results = scan_socket(addresses, ports, args.timeout, args.workers, args.banner)
    except (RuntimeError, TimeoutError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    duration = time.monotonic() - started

    report = make_report(addresses, ports, args.mode, results, duration)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    output_format = detect_format(args.output, args.format)
    writers = {
        "json": write_json,
        "csv": write_csv,
        "md": write_markdown,
        "html": write_html,
    }
    writers[output_format](report, args.output)
    print(f"Found {len(results)} open port(s); report written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
