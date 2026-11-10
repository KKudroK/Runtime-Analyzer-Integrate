"""Bounded allgs discovery from decoded runtime code and selected globals.

Static references establish candidate identity, not an execution history. Only
semantic globals authorized by extend_modules(image=...) may be searched.
"""
from dataclasses import replace
from .models import RuntimeSliceCandidate

_GLOBALS = ('data', 'bss', 'noptrdata', 'noptrbss')


def semantic_global_ranges(reader, modules):
    """Merged half-open writable/captured intersections, never image envelopes.

    Task4 may reuse this scope helper; callers still charge all reads and their
    own candidate budgets. Mapping selection is enforced by StateReader too.
    """
    intervals=[]
    for module in modules:
        if module.checks.get('selected_image')!='pass': continue
        for key in _GLOBALS:
            start,end=module.ranges.get(key,(None,None))
            if start is None or end is None: continue
            for mapping in reader.memory.mappings:
                if not (mapping.readable and mapping.writable and mapping.selected): continue
                for capture in reader.memory.captured_ranges:
                    lo=max(start,mapping.start,capture.start); hi=min(end,mapping.end,capture.end)
                    if lo<hi: intervals.append((lo,hi))
    merged=[]
    for lo,hi in sorted(intervals):
        if merged and lo<=merged[-1][1]: merged[-1]=(merged[-1][0],max(hi,merged[-1][1]))
        else: merged.append((lo,hi))
    return tuple(merged)


def _decoder():
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    except ImportError:
        return None
    decoder=Cs(CS_ARCH_X86,CS_MODE_64); decoder.detail=True
    return decoder


def _code_headers(reader, modules, metadata):
    decoder=_decoder(); headers={}; issues=[]
    if decoder is None: return headers, ('code decoder unavailable',)
    from capstone import CS_AC_READ, CS_AC_WRITE
    from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_INS_MOV
    module_ids={m.module_address for m in modules if m.checks.get('selected_image')=='pass'}
    found=set()
    for result in metadata.modules:
        if result.module.address not in module_ids: continue
        for function in result.functions:
            if function.name not in ('runtime.forEachG','runtime.allgadd'): continue
            found.add(function.name)
            reads={}; writes=set(); indexed=set(); evidence=[]; complete=True
            if not function.code_ranges: complete=False
            for start,end in function.code_ranges:
                if end<=start or end-start>1<<20:
                    complete=False; continue
                read=reader.read(start,end-start); evidence.append(read)
                if not read.complete:
                    complete=False; continue
                data=b''.join(f.data for f in read.fragments)
                instructions=list(decoder.disasm(data,start))
                if sum(i.size for i in instructions)!=len(data): complete=False
                for ins in instructions:
                    if ins.id!=X86_INS_MOV: continue # LEA is address-only
                    for index,op in enumerate(ins.operands):
                        if op.type!=X86_OP_MEM or op.size!=8: continue
                        mem=op.mem
                        if mem.base!=X86_REG_RIP:
                            if op.access & CS_AC_READ and mem.index and mem.scale==8:
                                indexed.add(mem.base)
                            continue
                        target=ins.address+ins.size+mem.disp
                        if not 0<=target<(1<<64): continue
                        if index==1 and op.access & CS_AC_READ and ins.operands[0].type==X86_OP_REG:
                            reads.setdefault(target,set()).add(ins.operands[0].reg)
                        if index==0 and op.access & CS_AC_WRITE and ins.operands[1].type==X86_OP_REG:
                            writes.add(target)
            eligible=[]
            for header,regs in reads.items():
                if header%8: continue
                if function.name=='runtime.forEachG':
                    if header+8 in reads and regs & indexed: eligible.append(header)
                elif all(header+i in reads and header+i in writes for i in (0,8,16)):
                    eligible.append(header)
            # Partial decode can corroborate structure, but cannot identify the
            # whole function's access relationship without complete boundaries.
            if complete:
                for header in eligible:
                    basis='code:'+function.name
                    item=headers.setdefault(header,{'basis':[],'evidence':[]})
                    if basis not in item['basis']: item['basis'].append(basis)
                    item['evidence'].extend(evidence)
            if not complete: issues.append(function.name+' code partial or undecodable')
            elif not eligible: issues.append(function.name+' has no eligible allgs relationship')
    if not found: issues.append('allgs discovery functions unavailable')
    return headers,tuple(issues)


def observe_g(reader, address, profile):
    """Independent g prefix observations; no identity merge by goid."""
    fields={}; issues=[]
    if not address or address%8 or address+profile.sizes['g']>=1<<64:
        return dict(address=address,fields=fields,status='invalid',issues=('invalid g pointer',))
    for key in ('m','atomicstatus','goid','waitreason','syscallsp','syscallpc','syscallbp','stktopsp','asyncSafePoint'):
        offset,size=profile.layouts['g'][key]; fields[key]=reader.field(address+offset,size)
    for key in ('lo','hi'):
        offset,size=profile.layouts['stack'][key]; fields['stack.'+key]=reader.field(address+offset,size)
    sched=address+profile.layouts['g']['sched'][0]
    for key in ('sp','pc','g','bp','ctxt','lr'):
        offset,size=profile.layouts['gobuf'][key]; fields['sched.'+key]=reader.field(sched+offset,size)
    required=('atomicstatus','goid','stack.lo','stack.hi')
    if any(fields[k].value is None for k in required): status='partial'; issues.append('g identity/stack fields unavailable')
    else:
        state=fields['atomicstatus'].value & ~profile.constants['runtime']['_Gscan']
        lo,hi=fields['stack.lo'].value,fields['stack.hi'].value
        if state not in (0,1,2,3,4,6,8,9,10,11) or fields['goid'].value==0:
            status='invalid'; issues.append('invalid g state/goid')
        elif not ((lo==hi==0 and state in (0,6,11)) or (0<lo<hi and lo%8==hi%8==0)):
            status='invalid'; issues.append('invalid g stack bounds')
        else: status='valid'
    if status=='valid' and any(f.value is None for f in fields.values()):
        status='partial'; issues.append('g fields partially captured')
    return dict(address=address,fields=fields,status=status,issues=tuple(issues))


def _validate(reader, header, profile, basis, observe, evidence=()):
    data=reader.field(header,8); length=reader.field(header+8,8,signed=True); capacity=reader.field(header+16,8,signed=True)
    issues=[]; records=[]; status='valid'; complete=True
    if any(x.value is None for x in (data,length,capacity)):
        status='partial'; complete=False; issues.append('slice header unavailable')
    elif not (0<=length.value<=capacity.value and (capacity.value==0 or data.value!=0)
              and data.value%8==0 and data.value+capacity.value*8<1<<64):
        status='invalid'; complete=False; issues.append('invalid slice header')
    else:
        limit=min(length.value,reader.budget.limits.max_goroutines)
        for index in range(limit):
            if reader.budget.remaining('decode_bytes')<8:
                issues.append('g slot decode budget exhausted'); complete=False; break
            pointer=reader.field(data.value+index*8,8)
            if pointer.value is None:
                item=dict(address=None,fields={},status='partial',issues=('g slot unavailable',))
            else:
                observed=observe(pointer.value)
                if observed is None:
                    issues.append('goroutine visit budget exhausted'); complete=False; break
                item=dict(observed)
            item.update(index=index,pointer=pointer)
            records.append(item)
            if item['status']!='valid': complete=False
        if limit<length.value: issues.append('goroutine slice length limit'); complete=False
        if length.value and not any(r['status']=='valid' for r in records):
            status='partial' if issues or any(r['status']=='partial' for r in records) else 'invalid'
        elif not complete: status='partial'
        pointers=[r['address'] for r in records if r['address'] is not None]
        if len(set(pointers))!=len(pointers): issues.append('duplicate g pointer in slice'); complete=False; status='partial'
    return RuntimeSliceCandidate(header,data,length,capacity,tuple(records),tuple(basis),'candidate',complete,
                                 tuple(issues),tuple(evidence)+(data,length,capacity),status)


def discover_allgs(reader, modules, metadata, profile):
    scopes=semantic_global_ranges(reader,modules)
    cache={}
    def observe(address):
        if address not in cache:
            if not reader.budget.consume('goroutines',1): return None
            cache[address]=observe_g(reader,address,profile)
        return cache[address]
    def scoped(header): return any(lo<=header and header+24<=hi for lo,hi in scopes)
    headers,code_issues=_code_headers(reader,modules,metadata); candidates={}
    for header,item in headers.items():
        if not scoped(header): continue
        if not reader.budget.consume('candidates',1): break
        candidates[header]=_validate(reader,header,profile,item['basis'],observe,item['evidence'])
    viable=[c for c in candidates.values() if c.status!='invalid']
    fallback=bool(code_issues) or len(viable)!=1 or not viable[0].completion
    scan_issues=[]
    if fallback:
        for start,end in scopes:
            cursor=start; carry=b''; carry_end=None
            while cursor<end:
                amount=min(65536,end-cursor,reader.budget.remaining('scan_bytes'))
                if not amount:
                    reader.budget.consume('scan_bytes',1); scan_issues.append('global scan budget exhausted'); break
                result=reader.read(cursor,amount,purpose='scan'); cursor+=amount
                if not result.complete: scan_issues.append('global scan partial')
                for fragment in result.fragments:
                    prefix=carry if carry_end==fragment.address else b''
                    blob=prefix+fragment.data; origin=fragment.address-len(prefix)
                    for offset in range((-origin)%8,len(blob)-23,8):
                        header=origin+offset
                        if not scoped(header): continue
                        data=int.from_bytes(blob[offset:offset+8],'little')
                        n=int.from_bytes(blob[offset+8:offset+16],'little',signed=True)
                        cap=int.from_bytes(blob[offset+16:offset+24],'little',signed=True)
                        if not (data>0 and data%8==0 and 0<n<=cap and n<=reader.budget.limits.max_goroutines and data+cap*8<1<<64): continue
                        if header in candidates:
                            c=candidates[header]
                            candidates[header]=replace(c,discovery_basis=tuple(dict.fromkeys(c.discovery_basis+('module_global',))))
                            continue
                        # Reject obvious non-g slices cheaply before allocating
                        # candidate count; retain each readable/missing slot later.
                        plausible=False
                        # ponytail: three-slot structural prefilter; code-derived
                        # headers bypass it. Expand only with bounded scan evidence.
                        for probe in range(min(n,3)):
                            pointer=reader.field(data+probe*8,8)
                            if pointer.value is None: continue
                            first=observe(pointer.value)
                            if first is None:
                                scan_issues.append('goroutine visit budget exhausted'); break
                            if first['status']=='valid': plausible=True; break
                        if not plausible: continue
                        if not reader.budget.consume('candidates',1): break
                        c=_validate(reader,header,profile,('module_global',),observe,(result,))
                        if c.status!='invalid': candidates[header]=c
                    carry=blob[-16:]; carry_end=fragment.address+len(fragment.data)
                if reader.budget.remaining('candidates')==0: scan_issues.append('candidate budget exhausted'); break
    diagnostics=tuple(dict.fromkeys(code_issues+tuple(scan_issues)+tuple(reader.budget.issues)))
    viable=[c for c in candidates.values() if c.status!='invalid']
    output=[]
    for c in candidates.values():
        code=any(s.startswith('code:') for s in c.discovery_basis)
        membership='confirmed' if code and len(viable)==1 else ('ambiguous' if len(viable)>1 else 'candidate')
        output.append(replace(c,membership_status=membership,issues=c.issues+diagnostics+(('structural fallback used',) if fallback else ())))
    if not output:
        output.append(RuntimeSliceCandidate(issues=diagnostics+('allgs unavailable',),membership_status='unknown',status='unavailable'))
    return tuple(sorted(output,key=lambda c:c.header or 0))
