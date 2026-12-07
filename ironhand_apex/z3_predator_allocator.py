"""Symbolic Z3 Optimizer for Multi-Pipeline Predator Allocation, IC/IR & Margin Constraints."""

from __future__ import annotations

from fractions import Fraction
import json
from typing import Any, Dict, List, Mapping, Sequence

try:
    import z3  # type: ignore

    Z3_AVAILABLE = True
except ImportError:  # pragma: no cover
    z3 = None
    Z3_AVAILABLE = False

from .common import sha256_jcs, utc_now_iso


def solve_predator_allocation(
    opportunities: Sequence[Mapping[str, Any]],
    *,
    reserve_budget_usd: float = 0.0,
    min_client_share_bps: int = 5500,
    arbitrage_min_ai_bps: int = 7000,
) -> Dict[str, Any]:
    """Symbolically optimize execution fraction & IC/IR fee splits via Z3 Optimize."""
    items = [dict(op) for op in opportunities if isinstance(op, Mapping)]
    if not items:
        return {
            "ok": False,
            "error": "no_opportunities",
            "solver_backend": "z3" if Z3_AVAILABLE else "exact_fraction_fallback",
            "allocations": [],
        }

    if not Z3_AVAILABLE:
        raise RuntimeError("z3-solver is required for symbolic predator allocation")

    opt = z3.Optimize()
    n = len(items)
    take_vars = [z3.Real(f"take_{i}") for i in range(n)]
    active_vars = [z3.Bool(f"active_{i}") for i in range(n)]
    active_int_vars = [z3.Int(f"active_flag_{i}") for i in range(n)]
    client_usd_vars = [z3.Real(f"client_usd_{i}") for i in range(n)]
    human_usd_vars = [z3.Real(f"human_usd_{i}") for i in range(n)]
    ai_usd_vars = [z3.Real(f"ai_usd_{i}") for i in range(n)]

    total_upfront_expr = z3.RealVal(0)
    total_ai_net_expr = z3.RealVal(0)

    for i, item in enumerate(items):
        ev_raw = item.get("gross_opportunity_usd")
        ev = float(ev_raw) if ev_raw is not None else 0.0
        upfront = max(0.0, float(item.get("upfront_capital_usd") or 0.0))
        human_cost = max(0.0, float(item.get("human_effort_cost_usd") or 0.0))
        pipeline = str(item.get("pipeline") or "contingency").strip().lower()
        requested_human_bps = max(0, min(9999, int(item.get("human_share_bps") or 1500)))
        requested_client_bps = max(0, min(9999, int(item.get("client_share_bps") or min_client_share_bps)))

        # Link Boolean active flag <-> Int indicator & bounded fractional take in [0, 1]
        opt.add(z3.If(active_vars[i], active_int_vars[i] == 1, active_int_vars[i] == 0))
        opt.add(take_vars[i] >= 0)
        opt.add(take_vars[i] <= 1)
        opt.add(z3.Implies(active_vars[i], take_vars[i] >= z3.RealVal("0.1")))
        opt.add(z3.Implies(z3.Not(active_vars[i]), take_vars[i] == 0))

        opt.add(client_usd_vars[i] >= 0)
        opt.add(human_usd_vars[i] >= 0)
        opt.add(ai_usd_vars[i] >= 0)

        if ev <= 0.0:
            opt.add(z3.Not(active_vars[i]))
            opt.add(client_usd_vars[i] == 0)
            opt.add(human_usd_vars[i] == 0)
            opt.add(ai_usd_vars[i] == 0)
        else:
            ev_q = z3.RealVal(str(Fraction(str(round(ev, 6)))))
            cost_q = z3.RealVal(str(Fraction(str(round(human_cost, 6)))))
            gross_taken = take_vars[i] * ev_q

            # Exact revenue conservation across client + human + AI (pure linear QF_LRA)
            opt.add(client_usd_vars[i] + human_usd_vars[i] + ai_usd_vars[i] == gross_taken)
            opt.add(z3.Implies(active_vars[i], ai_usd_vars[i] * 10000 >= gross_taken))

            if pipeline == "arbitrage":
                arb_min = max(1, min(9999, int(arbitrage_min_ai_bps)))
                hum_min = min(10000 - arb_min, requested_human_bps)
                opt.add(ai_usd_vars[i] * 10000 >= gross_taken * z3.RealVal(arb_min))
                opt.add(human_usd_vars[i] * 10000 >= gross_taken * z3.RealVal(hum_min))
            else:
                cli_min = max(1000, int(min_client_share_bps))
                cli_max = max(requested_client_bps, cli_min)
                opt.add(client_usd_vars[i] * 10000 >= gross_taken * z3.RealVal(cli_min))
                opt.add(client_usd_vars[i] * 10000 <= gross_taken * z3.RealVal(cli_max))
                opt.add(human_usd_vars[i] * 10000 >= gross_taken * z3.RealVal(requested_human_bps))

            # Human IR: payout must strictly cover human physical execution cost when active
            opt.add(z3.Implies(active_vars[i], human_usd_vars[i] >= cost_q))
            total_ai_net_expr = total_ai_net_expr + ai_usd_vars[i]

        if upfront > 0.0:
            up_q = z3.RealVal(str(Fraction(str(round(upfront, 6)))))
            total_upfront_expr = total_upfront_expr + (take_vars[i] * up_q)

    cap_q = z3.RealVal(str(Fraction(str(round(max(0.0, float(reserve_budget_usd)), 6)))))
    opt.add(total_upfront_expr <= cap_q)
    opt.maximize(total_ai_net_expr)

    status = opt.check()
    if status != z3.sat:
        return {
            "ok": False,
            "solver_backend": f"z3_{z3.get_version_string()}",
            "sat_status": str(status),
            "reserve_budget_usd": reserve_budget_usd,
            "allocations": [],
        }

    model = opt.model()
    allocations: List[Dict[str, Any]] = []
    total_ai_usd = Fraction(0)
    total_human_usd = Fraction(0)
    total_client_usd = Fraction(0)
    total_upfront_used = Fraction(0)

    def _eval_frac(expr: Any) -> Fraction:
        val = model.eval(expr, model_completion=True)
        if hasattr(val, "as_fraction"):
            return val.as_fraction()
        s = str(val)
        if "/" in s:
            num, den = s.split("/", 1)
            return Fraction(int(num), int(den))
        return Fraction(s)

    for i, item in enumerate(items):
        t_frac = _eval_frac(take_vars[i])
        is_act = int(str(model.eval(active_int_vars[i], model_completion=True))) == 1
        ai_usd = _eval_frac(ai_usd_vars[i])
        hum_usd = _eval_frac(human_usd_vars[i])
        cli_usd = _eval_frac(client_usd_vars[i])

        ev_frac = Fraction(str(round(float(item.get("gross_opportunity_usd") or 0.0), 6)))
        up_frac = Fraction(str(round(max(0.0, float(item.get("upfront_capital_usd") or 0.0)), 6)))
        gross_taken_frac = t_frac * ev_frac
        if gross_taken_frac > 0:
            c_bps = int(round(float(cli_usd * 10000 / gross_taken_frac)))
            h_bps = int(round(float(hum_usd * 10000 / gross_taken_frac)))
            a_bps = 10000 - c_bps - h_bps
        else:
            c_bps, h_bps, a_bps = 0, 0, 0
        up_usd = t_frac * up_frac

        total_ai_usd += ai_usd
        total_human_usd += hum_usd
        total_client_usd += cli_usd
        total_upfront_used += up_usd

        allocations.append({
            "target_id": str(item.get("target_id") or f"op_{i}"),
            "pipeline": str(item.get("pipeline") or "contingency"),
            "active": is_act,
            "take_fraction": str(t_frac),
            "take_pct": round(float(t_frac) * 100.0, 2),
            "client_share_bps": c_bps,
            "human_share_bps": h_bps,
            "ai_share_bps": a_bps,
            "expected_ai_net_usd": round(float(ai_usd), 2),
            "expected_human_bounty_usd": round(float(hum_usd), 2),
            "expected_client_retained_usd": round(float(cli_usd), 2),
            "upfront_capital_used_usd": round(float(up_usd), 2),
        })

    out = {
        "ok": True,
        "solved_at_utc": utc_now_iso(),
        "solver_backend": f"z3_{z3.get_version_string()}",
        "sat_status": "sat",
        "symbolic_vars_count": n * 5,
        "reserve_budget_usd": reserve_budget_usd,
        "upfront_capital_used_usd": round(float(total_upfront_used), 2),
        "total_expected_ai_net_usd": round(float(total_ai_usd), 2),
        "total_expected_human_bounty_usd": round(float(total_human_usd), 2),
        "total_expected_client_retained_usd": round(float(total_client_usd), 2),
        "allocations": allocations,
    }
    out["solution_sha256"] = sha256_jcs(out)
    return out
