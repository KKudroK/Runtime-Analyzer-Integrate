"""Simple runtime-state JSON from PodDump Core and manifest."""
import argparse
import json
import os
from pathlib import Path
import sys

from memory_input import InputFormatError, MemoryReadError, prepare_input

from . import recover_runtime_state
from .models import RuntimeStateReport


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Recover Go runtime state in the selected main image')
    parser.add_argument('--core', required=True, type=Path)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--out', type=Path, help='create a new JSON report; existing files are never overwritten')
    args = parser.parse_args(argv)
    version = None
    try:
        with prepare_input(args.core, args.manifest) as prepared:
            version = prepared.routing.version
            report = recover_runtime_state(prepared)
    except (OSError, InputFormatError, MemoryReadError, ValueError) as exc:
        report = RuntimeStateReport(version, 'failed', issues=(f'{type(exc).__name__}: {exc}',))
    payload = json.dumps(report.to_dict(), ensure_ascii=True, indent=2) + '\n'
    try:
        if args.out is None:
            sys.stdout.write(payload)
            sys.stdout.flush()
        else:
            with args.out.open('x', encoding='utf-8') as stream:
                stream.write(payload)
    except OSError as exc:
        if args.out is None and isinstance(exc, BrokenPipeError):
            # Prevent interpreter shutdown from flushing the broken pipe again.
            with open(os.devnull, 'wb') as sink:
                os.dup2(sink.fileno(), sys.stdout.fileno())
        sys.stderr.write(f'{type(exc).__name__}: {exc}\n')
        return 1
    return 0 if report.status == 'complete' else 1 if report.status == 'failed' else 2


if __name__ == '__main__':
    raise SystemExit(main())
