"""Emit a JSON input report; no metadata/state decoders run here."""
import argparse
import json
from pathlib import Path
import sys

from . import InputFormatError, InputLimits, prepare_input


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Inspect PodDump memory and select a Go backend')
    parser.add_argument('--core', required=True, type=Path)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--scan-mib', default=512, type=int, help='maximum BuildInfo scan MiB (default: 512)')
    parser.add_argument('--hash-core', action='store_true')
    parser.add_argument('--out', type=Path, help='create a new JSON report; existing files are never overwritten')
    args = parser.parse_args(argv)
    try:
        limits = InputLimits(max_scan_bytes=args.scan_mib << 20)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        with prepare_input(args.core, args.manifest, limits=limits, hash_core=args.hash_core) as prepared:
            report = prepared.to_dict()
        payload = json.dumps(report, ensure_ascii=True, indent=2) + '\n'
        if args.out is None:
            sys.stdout.write(payload)
        else:
            with args.out.open('x', encoding='utf-8') as stream:
                stream.write(payload)
        return 0 if report['routing']['status'] == 'selected' else 2
    except (OSError, InputFormatError, ValueError) as exc:
        error = dict(schema_version=1, analysis_executed=False,
                     error=dict(type=type(exc).__name__, message=str(exc)))
        sys.stderr.write(json.dumps(error, ensure_ascii=True) + '\n')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
