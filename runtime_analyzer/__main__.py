"""The sole user CLI: five layers, five files, one final JSON summary."""
import argparse
import json
import os
from pathlib import Path
import sys

from memory_input import InputFormatError, InputLimits, MemoryReadError
from runtime_state import RuntimeLimits
from code_reconstruction import CodeLimits
from artifact_extraction import ArtifactLimits
from . import analyze


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Analyze PodDump Go memory through all five layers')
    parser.add_argument('--core', required=True, type=Path)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path, help='new output directory; never overwritten')
    parser.add_argument('--hash-core', action='store_true')
    parser.add_argument('--scan-mib', type=int, default=512, help='input BuildInfo scan MiB')
    parser.add_argument('--runtime-scan-mib', type=int, default=512)
    parser.add_argument('--runtime-decode-mib', type=int, default=256)
    parser.add_argument('--runtime-depth', type=int, default=24)
    parser.add_argument('--code-read-mib', type=int, default=256)
    parser.add_argument('--code-functions', type=int, default=200_000)
    parser.add_argument('--artifact-records', type=int, default=10_000)
    parser.add_argument('--artifact-bytes-mib', type=int, default=16)
    args = parser.parse_args(argv)
    try:
        input_limits = InputLimits(max_scan_bytes=args.scan_mib << 20)
        runtime_limits = RuntimeLimits(max_scan_bytes=args.runtime_scan_mib << 20,
                                       max_decode_bytes=args.runtime_decode_mib << 20,
                                       max_depth=args.runtime_depth)
        code_limits = CodeLimits(max_read_bytes=args.code_read_mib << 20, max_functions=args.code_functions)
        artifact_limits = ArtifactLimits(max_records=args.artifact_records, max_bytes=args.artifact_bytes_mib << 20)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        report = analyze(args.core, args.manifest, args.out, input_limits=input_limits,
                         runtime_limits=runtime_limits, code_limits=code_limits,
                         artifact_limits=artifact_limits, hash_core=args.hash_core)
        sys.stdout.write(json.dumps(report.to_dict(), ensure_ascii=True, allow_nan=False) + '\n')
        sys.stdout.flush()
    except (OSError, InputFormatError, MemoryReadError, ValueError) as exc:
        if isinstance(exc, BrokenPipeError):
            # Discard the buffered summary so interpreter shutdown cannot flush
            # the closed pipe again and replace our explicit failure exit code.
            with open(os.devnull, 'wb') as sink:
                os.dup2(sink.fileno(), sys.stdout.fileno())
        sys.stderr.write(json.dumps(dict(status='failed', error=dict(
            type=type(exc).__name__, message=str(exc))), ensure_ascii=True) + '\n')
        return 1
    return 0 if report.status == 'complete' else 1 if report.status == 'failed' else 2


if __name__ == '__main__':
    raise SystemExit(main())
