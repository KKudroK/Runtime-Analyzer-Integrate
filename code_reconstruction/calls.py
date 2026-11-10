"""Bounded interprocedural machine effects over canonical in-memory results."""
from dataclasses import dataclass, field
from .analysis import AdvancedLimit
from .abi import normal_abi, resolve_signatures
from .ir import _owned, _call_targets, lift_function
from .dataflow import solve_function
from .call_context.effects import CallEffects
from .call_context.summaries import summarize
from runtime_state.profiles import select_runtime_profile


@dataclass
class CallAnalysis:
    identities: tuple
    revision: int = 0
    converged: bool = False
    issues: list = field(default_factory=list)
    signatures: object = None
    summaries: dict = field(default_factory=dict)
    analysis_counts: dict = field(default_factory=dict)
    call_context: list = field(default_factory=list)
    helper_proofs: dict = field(default_factory=dict)


def analyze_calls(ctx, functions):
    functions=tuple(functions)
    if len({code.key for code in functions}) != len(functions):
        raise ValueError('duplicate function identity')
    for code in functions:
        _owned(ctx,code)
    identities=tuple(code.key for code in functions)
    if ctx.call_analysis is not None:
        if ctx.call_analysis.identities != identities:
            raise ValueError('call analysis already bound to a different function set')
        return functions
    report=CallAnalysis(identities)
    ctx.call_analysis=report
    decision=select_runtime_profile(ctx.prepared)
    report.signatures=resolve_signatures(ctx,functions,decision=decision)
    abi={code.key for code in functions if normal_abi(ctx,code,decision=decision)}
    for code in functions:
        code.call_analysis=report;code.signature=report.signatures.records.get(code.key)
    if report.signatures.issues:
        report.issues.extend(report.signatures.issues)
    previous={}
    try:
        # Initial local result is revision zero. Reanalysis never resets counters.
        for code in functions:
            lift_function(ctx,code);solve_function(ctx,code)
            previous[code.key]=summarize(code.ir,code.dataflow,code.key in abi,ctx.engine_budget)
            report.summaries[code.key]=previous[code.key]
        report.summaries=previous
        from .runtime_models import call_models
        models,proofs=call_models(ctx,functions,decision)
        report.helper_proofs=proofs
        for revision in range(1,min(4,ctx.budget.limits.max_summary_updates)+1):
            report.revision=revision
            ctx.engine_budget.take('summary_nodes',len(previous))
            report.summaries=dict(previous)
            updated={};all_current=True
            for code in functions:
                ctx.engine_budget.take('summary_nodes',len(code.calls))
                bindings={pc:previous.get(target['identity']) for pc,target in _call_targets(code).items()}
                effects=CallEffects(ctx._session_token,code.key,revision,bindings,models.get(code.key,{}))
                count=len(code.dataflow_attempts)
                solve_function(ctx,code,summaries=effects)
                if len(code.dataflow_attempts)==count or code.dataflow.revision!=revision or not code.dataflow.status.convergence:
                    all_current=False
                if not all_current and code.dataflow.revision!=revision:
                    # Preserve the old report AND its matching summary revision.
                    updated[code.key]=previous[code.key]
                else:
                    updated[code.key]=summarize(code.ir,code.dataflow,code.key in abi,ctx.engine_budget)
                report.summaries[code.key]=updated[code.key]
            report.summaries=updated
            if all_current and all(updated[key].digest()==previous[key].digest() for key in identities):
                report.converged=True;break
            previous=updated
            if not all_current:
                report.issues.append('retained_or_incomplete_dataflow_revision');break
        if not report.converged and not report.issues:
            report.issues.append('summary_updates_limit')
    except AdvancedLimit as exc:
        report.issues.append(str(exc))
    finally:
        for code in functions:
            code.summary=report.summaries.get(code.key)
            report.analysis_counts[code.key]=len(code.dataflow_attempts)
            if code.dataflow is not None:
                for call in code.dataflow.calls:
                    report.call_context.append(dict(identity=list(code.key),dataflow_revision=code.dataflow.revision,**call))
    return functions
