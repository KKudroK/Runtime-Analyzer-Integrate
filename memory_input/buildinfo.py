"""Bounded Go inline BuildInfo discovery, independent of runtime metadata/layouts."""
import re
from dataclasses import dataclass, replace

from .buildinfo_text import parse_build_settings
from .elf import ADDRESS_LIMIT
from .errors import MemoryReadError
from .images import build_scan_ranges, _subtract
from .models import BuildInfoCandidate, BuildInfoReport, EvidenceRange, ScanRange, ScanUsage

MAGIC = b'\xff Go buildinf:'
START = bytes.fromhex('3077af0c9274080241e1c107e6d618e6')
END = bytes.fromhex('f932433186182072008242104116d8f2')
RELEASE = re.compile(r'(go\d+\.\d+\.\d+)(?: X:([^\r\n]+))?\Z', re.ASCII)


class DecodeLimitError(ValueError):
    pass


@dataclass
class DecodeBudget:
    max_bytes: int
    used_bytes: int = 0

    def __post_init__(self):
        if type(self.max_bytes) is not int or self.max_bytes <= 0 or self.used_bytes != 0:
            raise ValueError('decode budget needs a positive maximum and zero initial usage')


def decode_buildinfo(memory, address, *, limits, budget):
    candidate = BuildInfoCandidate(address)
    cursor, role = address, 'header'
    evidence = []

    def read(size):
        nonlocal cursor
        if type(cursor) is not int or not 0 <= cursor < ADDRESS_LIMIT or cursor + size > ADDRESS_LIMIT:
            raise ValueError('BuildInfo address overflow')
        if cursor + size - address > limits.max_blob_bytes:
            raise DecodeLimitError('BuildInfo blob limit')
        if size > budget.max_bytes - budget.used_bytes:
            raise DecodeLimitError('BuildInfo total decode limit')
        chunks = []
        end = cursor + size
        while cursor < end:
            n = min(end - cursor, limits.max_read_bytes)
            result = memory.read_va_partial(cursor, n)
            for fragment in result.fragments:
                evidence.append(EvidenceRange(fragment.address, len(fragment.data), fragment.file_offset, role))
                budget.used_bytes += len(fragment.data)
            if not result.complete:
                raise MemoryReadError(result)
            chunks.extend(f.data for f in result.fragments)
            cursor += n
        return b''.join(chunks)

    def string(maximum):
        length = 0
        for shift in range(0, 70, 7):
            byte = read(1)[0]
            if shift == 63 and byte > 1:
                raise ValueError('BuildInfo varint overflow')
            length |= (byte & 127) << shift
            if byte < 128:
                if length > maximum:
                    raise DecodeLimitError('BuildInfo string length limit')
                return read(length)
        raise ValueError('unterminated BuildInfo varint')

    try:
        if type(address) is not int or address < 0 or address >= ADDRESS_LIMIT or address % 16:
            return replace(candidate, version_status='rejected', issues=('invalid BuildInfo alignment/address',))
        header = read(32)
        if header[:14] != MAGIC:
            return replace(candidate, version_status='rejected', evidence=tuple(evidence), issues=('invalid BuildInfo magic',))
        if header[14:16] != b'\x08\x02':
            return replace(candidate, version_status='unsupported_format', evidence=tuple(evidence),
                           issues=(f'unsupported BuildInfo ptrsize={header[14]} flags={header[15]}',))
        role = 'version'
        version = string(limits.max_version_bytes).decode('utf-8')
        if not version or any(ord(c) < 32 for c in version):
            raise ValueError('invalid Go version text')
        match = RELEASE.fullmatch(version)
        candidate = replace(candidate, raw_version=version, release=match[1] if match else None,
                            experiment_suffix=match[2] if match else None,
                            version_status='valid', version_end=cursor)
        role = 'settings'
        framed = string(limits.max_blob_bytes)
        if not framed:
            candidate = replace(candidate, settings_status='empty')
        else:
            if len(framed) < 33 or not framed.startswith(START) or not framed.endswith(END) or framed[-17] != 10:
                raise ValueError('invalid module info framing')
            text = framed[16:-16].decode('utf-8')
            settings, issues = parse_build_settings(text)
            values = {}
            for key, value in settings:
                values.setdefault(key, set()).add(value)
            conflicts = sorted(k for k, v in values.items() if len(v) > 1)
            issues.extend(f'settings_conflict:{key}' for key in conflicts)
            experiments = values.get('GOEXPERIMENT', set())
            consistency = 'not_comparable'
            if candidate.experiment_suffix is not None and experiments:
                consistency = 'matching_text' if experiments == {candidate.experiment_suffix} else 'unverified_difference'
            candidate = replace(candidate, settings=tuple(settings), settings_text=text,
                                settings_status='settings_conflict' if conflicts else ('partial' if issues else 'valid'),
                                issues=tuple(issues), experiment_consistency=consistency)
    except (MemoryReadError, ValueError) as exc:
        state = ('unavailable' if isinstance(exc, MemoryReadError) else
                 'limited' if isinstance(exc, DecodeLimitError) else 'invalid')
        if candidate.version_status == 'valid':
            candidate = replace(candidate, settings_status='partial' if state == 'limited' else state)
        else:
            candidate = replace(candidate, version_status=state)
        candidate = replace(candidate, issues=(*candidate.issues, str(exc)))
    return replace(candidate, evidence=tuple(evidence))


def _associate(candidate, images):
    # Header/version must fit the SAME image's initialized bytes. Settings may be
    # absent; their damage does not erase a readable version.
    end = candidate.version_end or candidate.address + len(MAGIC)
    matches = [image.image_id for image in images.images if not list(_subtract(
        candidate.address, end, [(r.start, r.end) for r in image.load_ranges]))]
    return replace(candidate, image_id=matches[0] if len(matches) == 1 else None)


def scan_buildinfo(memory, images, *, limits):
    ranges = build_scan_ranges(memory, images)
    candidates, unscanned, issues = [], [], []
    budget = DecodeBudget(limits.max_decode_bytes)
    scan_bytes, tail, previous = 0, b'', None
    hits = set()
    stopped = False
    for region in ranges:
        cursor = region.start
        if stopped:
            unscanned.append(region)
            continue
        while cursor < region.end:
            remaining = limits.max_scan_bytes - scan_bytes
            if remaining <= 0:
                issues.append('scan byte limit reached')
                stopped = True
                unscanned.append(replace(region, start=cursor))
                break
            size = min(limits.scan_chunk_bytes, limits.max_read_bytes, region.end - cursor, remaining)
            result = memory.read_va_partial(cursor, size)
            scan_bytes += sum(len(f.data) for f in result.fragments)
            for gap in result.gaps:
                unscanned.append(ScanRange(gap.start, gap.end, region.image_id, region.purpose))
                issues.append(f'scan gap at {gap.start:#x}: {gap.reason}')
            for fragment in result.fragments:
                if previous != fragment.address:
                    tail = b''
                data = tail + fragment.data
                base = fragment.address - len(tail)
                offset = 0
                while (position := data.find(MAGIC, offset)) >= 0:
                    address = base + position
                    offset = position + 1
                    if address % 16 or address in hits:
                        continue
                    if len(hits) >= limits.max_candidates:
                        stopped = True
                        issues.append('BuildInfo candidate limit reached')
                        break
                    hits.add(address)
                    candidate = decode_buildinfo(memory, address, limits=limits, budget=budget)
                    candidates.append(_associate(candidate, images))
                tail, previous = data[-13:], fragment.address + len(fragment.data)
                if stopped:
                    break
            if stopped:
                unscanned.append(replace(region, start=cursor))
                break
            cursor += size
    main = images.main_image_id
    unresolved_main = any(any(r.start <= c.address < r.end for r in images.main_search_ranges)
                          and (c.version_status not in ('valid', 'rejected') or c.image_id != main)
                          for c in candidates)
    main_scan = main is not None and not unresolved_main and not any(r.purpose == 'main' for r in unscanned)
    return BuildInfoReport(tuple(candidates), not unscanned, main_scan,
                           main is not None and not images.search_coverage,
                           ScanUsage(scan_bytes, budget.used_bytes, len(candidates)), tuple(unscanned), tuple(issues))
