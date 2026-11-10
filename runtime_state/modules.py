"""Runtime-private fields of metadata-selected modules, never a module scan.

Ranges are half open. `gofunc` is a selected-image readable mapping envelope,
not the semantic extent of go:funcdesc; every consumer must bound its payload.
"""
from memory_input.models import EvidenceRange
from .models import FieldObservation, RuntimeModule, SliceObservation

_LIMIT = 1 << 64


def contains(bounds, address, size=1):
    a, b = bounds
    return (type(address) is int and type(size) is int and size >= 0
            and a is not None and b is not None and 0 <= a <= address
            and address + size <= b <= _LIMIT)


def slice_range(item, stride=1):
    if item is None:
        return (None, None)
    a, n, cap = item.data.value, item.length.value, item.capacity.value
    if (None in (a, n, cap) or not 0 <= n <= cap or a < 0
            or a+n*stride > _LIMIT or (n and not a)):
        return (None, None)
    return a, a+n*stride


def _same_image_range(memory, origin, start, end):
    if origin is None or not origin.path.startswith('/') or not start or start>end:
        return False
    cursor=start
    while cursor<end:
        mapping=memory.find_mapping(cursor)
        if not (mapping and mapping.path==origin.path and mapping.readable
                and mapping.selected and mapping.is_file_backed):
            return False
        cursor=min(mapping.end,end)
    return True


def extend_modules(reader, metadata, profile):
    records = []
    for result in metadata.modules:
        md = result.module
        fields, slices, ranges, checks, issues = dict(md.scalars), dict(md.slices), {}, {}, []
        if md.address is None or not 0 < md.address <= _LIMIT-profile.sizes['moduledata']:
            records.append(RuntimeModule(md.address, md, status='invalid', issues=('module address unavailable/overflow',)))
            continue
        for key, (off, width) in profile.layouts['moduledata'].items():
            if key in ('typelinks', 'itablinks', 'textsectmap'):
                slices[key] = SliceObservation(*(reader.field(md.address+off+n, 8, signed=n!=0) for n in (0, 8, 16)))
            elif key in ('gcdatamask', 'gcbssmask'):
                fields[key+'.n'] = reader.field(md.address+off, 4, signed=True)
                fields[key+'.bytedata'] = reader.field(md.address+off+8, 8)
            else:
                fields[key] = reader.field(md.address+off, width)

        def value(key):
            return fields.get(key, FieldObservation()).value

        def bounds(key, a, b):
            valid = a is not None and b is not None and 0 <= a <= b <= _LIMIT
            state = 'partial' if None in (a, b) else 'pass' if valid else 'invalid'
            checks[key] = state
            ranges[key] = (a, b) if valid else (None, None)
            if state != 'pass': issues.append(key+': '+state)
            return ranges[key]

        for key in ('data', 'bss', 'noptrdata', 'noptrbss', 'text', 'types'):
            bounds(key, value(key), value('e'+key))
        origin = reader.memory.find_mapping(md.header.address)
        base, end = ranges['types']
        if base is not None and end is not None and not _same_image_range(reader.memory,origin,base,end):
            ranges['types']=(None,None); checks['types']='invalid'; issues.append('types: outside selected-image readable mappings')
            base,end=None,None
        if profile.release == 'go1.27.3':
            length = value('typedesclen')
            desc_end = base+length if None not in (base, length) else None
            bounds('type_descriptors', base, desc_end)
            if desc_end is not None and (end is None or desc_end > end or length < 8):
                ranges['type_descriptors'] = (None, None); checks['type_descriptors'] = 'invalid'
                issues.append('type_descriptors: outside types or missing pointer prefix')
            offset, size = value('itaboffset'), value('itabsize')
            a = base+offset if None not in (base, offset) else None
            b = a+size if None not in (a, size) else None
            bounds('itabs', a, b)
            if None not in (a, b) and not contains(ranges['types'], a, b-a):
                ranges['itabs'] = (None, None); checks['itabs'] = 'invalid'; issues.append('itabs: outside types')
        else:
            ranges['type_descriptors'] = ranges['types']; checks['type_descriptors'] = checks['types']
            for key, stride in (('typelinks', 4), ('itablinks', 8)):
                ranges[key] = slice_range(slices.get(key), stride)
                checks[key] = 'pass' if ranges[key][0] is not None else 'partial'
        for key in ('pctab', 'pclntable', 'cutab', 'filetab', 'funcnametab'):
            ranges[key] = slice_range(slices.get(key), 4 if key == 'cutab' else 1)
            checks[key] = 'pass' if ranges[key][0] is not None else 'partial'
        start = value('gofunc')
        origin = reader.memory.find_mapping(md.header.address)
        mapping = reader.memory.find_mapping(start) if start is not None and 0 < start < _LIMIT else None
        if (origin and mapping and origin.path.startswith('/') and mapping.path == origin.path
                and mapping.readable and mapping.selected and mapping.is_file_backed):
            ranges['gofunc'] = (start, mapping.end); checks['gofunc'] = 'mapping_envelope'
        else:
            ranges['gofunc'] = (None, None); checks['gofunc'] = 'partial'; issues.append('gofunc: selected-image envelope unavailable')
        for key in ('typemap', 'next'):
            checks[key] = 'unsupported' if value(key) else 'pass' if value(key) == 0 else 'partial'
            if checks[key] != 'pass': issues.append(key+': '+checks[key])
        evidence = tuple(EvidenceRange(f.address, len(f.data), f.file_offset, key)
                         for key, obs in fields.items() if obs.read for f in obs.read.fragments)
        status = 'invalid' if 'invalid' in checks.values() else 'partial' if issues or any(o.value is None for o in fields.values()) else 'valid'
        records.append(RuntimeModule(md.address, md, ranges, fields, slices, checks, status, tuple(issues), evidence))
    return tuple(records)
