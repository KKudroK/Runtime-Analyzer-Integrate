"""Bounded byte-pattern scans over selected-image captured virtual addresses."""
from dataclasses import replace

from memory_input.models import PreparedInput, ScanRange

from .models import MetadataBudget, ScanResult


def _merge(ranges):
    merged = []
    for region in sorted(ranges, key=lambda r: (r.start, r.end)):
        if merged and region.start <= merged[-1].end:
            merged[-1] = replace(merged[-1], end=max(merged[-1].end, region.end))
        else:
            merged.append(region)
    return tuple(merged)


def selected_scan_ranges(prepared: PreparedInput) -> tuple[ScanRange, ...]:
    """Selected image loads intersect selected process mappings, in VA order.

    Keep uncaptured extents here so the scanner can report missing coverage.
    This is file-backed image scope, not ownership of anonymous runtime data.
    """
    image = next((image for image in prepared.images.images
                  if image.image_id == prepared.routing.image_id), None)
    if image is None or prepared.routing.status != 'selected':
        return ()
    ranges = []
    mappings = iter(prepared.memory.mappings)
    mapping = next(mappings, None)
    for load in sorted(image.load_ranges, key=lambda r: r.start):
        while mapping is not None and mapping.end <= load.start:
            mapping = next(mappings, None)
        while mapping is not None and mapping.start < load.end:
            start, end = max(mapping.start, load.start), min(mapping.end, load.end)
            if mapping.selected and start < end:
                ranges.append(ScanRange(start, end, image.image_id, 'metadata'))
            if mapping.end > load.end:
                break
            mapping = next(mappings, None)
    return _merge(ranges)


def scan_bytes(memory, ranges: tuple[ScanRange, ...], needle: bytes, *,
               budget: MetadataBudget) -> ScanResult:
    """Scan a VA-ordered union, charging unique read bytes and examined matches.

    All matches, including later-invalid structure candidates, cost one candidate.
    Missing captured bytes and unexamined tails remain explicit. No pattern may
    bridge a VA gap. Every invocation appends its result to budget.scan_results.
    """
    if not isinstance(needle, bytes) or not needle:
        raise ValueError('scan needle must be nonempty bytes')
    memory.verify_unchanged()
    desired = _merge(ranges)
    pieces, unscanned = [], []
    captures = iter(memory.captured_ranges)
    captured = next(captures, None)
    for region in desired:
        cursor = region.start
        while captured is not None and captured.end <= cursor:
            captured = next(captures, None)
        while cursor < region.end:
            if captured is None or captured.start >= region.end:
                unscanned.append(replace(region, start=cursor))
                break
            if cursor < captured.start:
                stop = min(region.end, captured.start)
                unscanned.append(replace(region, start=cursor, end=stop))
                cursor = stop
            else:
                stop = min(region.end, captured.end)
                pieces.append(replace(region, start=cursor, end=stop))
                cursor = stop
                if cursor == captured.end:
                    captured = next(captures, None)
    matches, issues = [], []
    if unscanned:
        issues.append('selected scan ranges contain uncaptured bytes')
    tail, tail_end = b'', None
    stopped = False
    for index, region in enumerate(pieces):
        cursor = region.start
        while cursor < region.end:
            remaining = budget.remaining('scan_bytes')
            if not remaining:
                budget.consume('scan_bytes', 1)
                issues.append('scan_bytes budget exhausted')
                unscanned.append(replace(region, start=cursor))
                stopped = True
                break
            size = min(budget.limits.scan_chunk_bytes, memory.limits.max_read_bytes,
                       region.end - cursor, remaining)
            budget.consume('scan_bytes', size)
            memory.verify_unchanged()
            result = memory.read_va_partial(cursor, size)
            for gap in result.gaps:
                unscanned.append(replace(region, start=gap.start, end=gap.end))
                issues.append(f'scan gap at {gap.start:#x}: {gap.reason}')
            for fragment in result.fragments:
                if tail_end != fragment.address:
                    tail = b''
                data = tail + fragment.data
                base = fragment.address - len(tail)
                position = 0
                while (found := data.find(needle, position)) >= 0:
                    address = base + found
                    position = found + 1
                    if not budget.consume('candidates', 1):
                        issues.append('candidates budget exhausted')
                        unscanned.append(replace(region, start=address))
                        stopped = True
                        break
                    matches.append(address)
                if stopped:
                    break
                tail = data[-(len(needle) - 1):] if len(needle) > 1 else b''
                tail_end = fragment.address + len(fragment.data)
            cursor += size
            if result.gaps:
                # Never retry a captured read error indefinitely. Preserve every
                # successfully examined match, and report all remaining work.
                stopped = True
                memory.verify_unchanged()
            if stopped:
                if cursor < region.end:
                    unscanned.append(replace(region, start=cursor))
                break
        if stopped:
            unscanned.extend(pieces[index + 1:])
            break
    memory.verify_unchanged()
    result = ScanResult(tuple(matches), not unscanned, _merge(unscanned), tuple(dict.fromkeys(issues)))
    budget.scan_results.append(result)
    return result
