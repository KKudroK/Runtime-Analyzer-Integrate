"""Apply a normal-return summary to the caller's pre-call symbolic state."""
from dataclasses import dataclass,field
from code_reconstruction.instruction_ir.models import Expr
from code_reconstruction.instruction_ir.registers import CANONICAL

@dataclass
class CallEffects:
    session_token: object
    caller: tuple
    revision: int
    bindings: dict
    models: dict = field(default_factory=dict)
    def apply(self,solver,state,before,key,pc,evidence):
        if pc in self.models:return self.models[pc].apply(solver,state,before,key,pc,evidence)
        summary=self.bindings.get(pc)
        if summary is None:return False
        if summary.session_token!=self.session_token:raise ValueError('mixed summary session')
        if not summary.normal_stack:return False
        target=solver.ir.call_targets.get(pc)
        call=solver.call_rows.get(pc,{})
        instruction=solver.instructions.get(pc)
        effects=[] if instruction is None else [e for e in instruction.effects if e.kind=='call']
        if (target is None or tuple(summary.identity)!=target['identity'] or
            call.get('target',{}).get('constant')!=target['entry_pc'] or
            instruction is None or not instruction.supported or len(effects)!=1 or
            effects[0].expr.op!='const' or effects[0].expr.width!=64 or
            effects[0].expr.value!=target['entry_pc']):return False
        cache={};entry=before.copy()
        sp=Expr('sub',64,(Expr('reg',64,name='rsp'),Expr('const',64,value=8)))
        entry.registers['rsp']=solver.expression(sp,before,pc,evidence,cache)
        call=solver.call_rows.get(pc,{})
        ret=solver.values.define((key,'return_pc'),64,'const',constant=call.get('return_pc'),pc=pc,evidence=evidence)
        solver.mem.store(entry,entry.registers['rsp'],ret,64,(key,'call_push'),pc=pc,evidence=evidence)
        def evaluate(expr):
            if expr.op=='unknown':
                return solver.values.define((key,'summary_unknown',expr.width),expr.width,'unknown_summary',
                    [entry.memory]+list(entry.registers.values()),pc=pc,evidence=evidence)
            # Recursive substitution of unknown nodes retains conservative dependencies.
            if any(a.op=='unknown' for a in expr.args):
                return solver.values.define((key,'summary_unknown_nested',expr),expr.width,'unknown_summary',
                    [entry.memory]+list(entry.registers.values()),pc=pc,evidence=evidence)
            return solver.expression(expr,entry,pc,evidence,{})
        registers={n:evaluate(e) for n,e in summary.registers.items()}
        writes=[(evaluate(a),evaluate(v),w) for a,v,w in summary.writes]
        # All expressions refer to callee entry before any summarized write.
        if summary.memory_unknown:
            state.cells.clear();state.memory_unknown=True
            state.memory=solver.values.define((key,'summary_memory'),0,'unknown_memory',
                [entry.memory]+list(entry.registers.values()),pc=pc,evidence=evidence)
            solver.boundary(pc,'call_summary','callee_unknown_memory_effects',evidence)
        solver.mem.store(state,entry.registers['rsp'],ret,64,(key,'return_pc_write'),pc=pc,evidence=evidence)
        for i,(address,value,width) in enumerate(writes):solver.mem.store(state,address,value,width,(key,'summary_write',i),pc=pc,evidence=evidence)
        for name,width in CANONICAL.items():
            state.registers[name]=registers.get(name) or solver.values.define((key,'summary_missing',name),width,'unknown_summary',
                [entry.memory]+list(entry.registers.values()),pc=pc,evidence=evidence)
        state.registers['rsp']=before.registers['rsp']
        call.update(summary_identity=list(summary.identity),summary_revision=summary.revision,summary_status=summary.status,summary_digest=summary.digest())
        if summary.status!='modeled':solver.boundary(pc,'call_summary','partial_callee_summary',evidence)
        return True
