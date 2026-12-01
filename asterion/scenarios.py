"""Investment what-if: compare investment options against today's baseline plan.

Each option changes the input data the way the investment would change the
estate, then the whole pipeline runs again. All costs and effects are
ILLUSTRATIVE assumptions, shown in the UI and editable here.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

from . import pipeline as P


@dataclass(frozen=True)
class Assumptions:
    segmentation_cost_per_site_gbp: float = 350_000      # OT firewalls, design, commissioning
    contractor_day_rate_gbp: float = 850
    contractor_hours_per_week: float = 30                 # remediation hours each contractor delivers
    inventory_tool_cost_gbp: float = 180_000              # licence + 1st-year integration
    inventory_rating_fill_rate: float = 0.80              # share of unrated assets that get a real rating
    extra_window_hours: float = 8                         # one extra planned stop per site in the horizon
    extra_window_days_from_now: int = 7
    annual_incident_loss_gbp: float | None = None         # default: from 24-month incident history


OPTIONS = {
    "segmentation": "OT network segmentation at selected sites",
    "contractors": "2 contract remediation specialists (1 IT, 1 OT)",
    "inventory": "Asset-inventory clean-up tool (criticality + ID matching)",
    "windows": "Extra OT maintenance window where no shutdown is due",
}


def _copy(d):
    return {k: v.copy() for k, v in d.items()}


def apply_option(d, option: str, a: Assumptions, weeks: int, sites=None, seed: int = 11):
    """Return (modified data, cost £, notes)."""
    d = _copy(d)
    fac = d["facilities"]
    if option == "segmentation":
        sites = list(sites) if sites else fac.facility_id.tolist()
        segs = d["network_segments"]
        mask = (segs.zone == "OT cell") & segs.facility_id.isin(sites)
        segs.loc[mask, "separated_from_it"] = True
        new = pd.DataFrame({"control_id": [f"CTL-NEW-{i}" for i in range(mask.sum())],
                            "segment_id": segs.loc[mask, "segment_id"].values,
                            "control_type": "Firewall / segmentation", "effectiveness": "effective",
                            "last_assessed": P.TODAY})
        d["controls"] = pd.concat([d["controls"], new], ignore_index=True)
        return d, a.segmentation_cost_per_site_gbp * len(sites), f"{len(sites)} site(s)"
    if option == "contractors":
        extra = pd.DataFrame({"staff_id": ["C01", "C02"], "skill": ["IT patching", "OT engineering"],
                              "remediation_hours_per_week": [a.contractor_hours_per_week] * 2,
                              "day_rate_gbp": [a.contractor_day_rate_gbp] * 2})
        d["staff"] = pd.concat([d["staff"], extra], ignore_index=True)
        # Costed as an annual run-rate: the extra throughput is assumed to continue all year
        return d, 2 * a.contractor_day_rate_gbp * 220, "annual run-rate (220 days each)"
    if option == "inventory":
        rng = np.random.default_rng(seed)
        for name, choices, p in [("it_assets", [1, 2, 3, 4], [0.35, 0.35, 0.2, 0.1]),
                                 ("ot_assets", [2, 3, 4], [0.3, 0.4, 0.3])]:
            t = d[name]
            gap = t.criticality.isna() & (rng.random(len(t)) < a.inventory_rating_fill_rate)
            t.loc[gap, "criticality"] = rng.choice(choices, gap.sum(), p=p)
            t["last_updated"] = P.TODAY  # tool keeps the inventory current
        # Reconciled identifiers: scanner refs rewritten to canonical asset IDs where resolvable
        assets = P.asset_master(d)
        m = P.match_assets(d["vulnerabilities"], assets)
        ok = m.asset_id.notna()
        d["vulnerabilities"].loc[ok, "asset_ref"] = m.loc[ok, "asset_id"]
        return d, a.inventory_tool_cost_gbp, "ratings + ID reconciliation"
    if option == "windows":
        # Only sites whose next planned shutdown falls outside the plan horizon need an extra stop
        need = fac.next_shutdown > P.TODAY + pd.Timedelta(weeks=weeks)
        fac.loc[need, "next_shutdown"] = P.TODAY + pd.Timedelta(days=a.extra_window_days_from_now)
        lost = (fac.loc[need, "downtime_cost_per_hour_gbp"] * a.extra_window_hours).sum()
        return d, float(lost), (f"{a.extra_window_hours:g}h stop at {', '.join(fac.loc[need, 'facility_id'])} "
                                "(cost = lost production)")
    raise ValueError(option)


def evaluate(d, weeks: int, w: P.Weights | None = None) -> dict:
    f, _ = P.score(d, w)
    acts = P.build_actions(f, d)
    p = P.plan(acts, d, weeks)
    total = f.business_risk.sum()
    # Share of each action's risk the plan removes: 1 if fixed, 0.5 if OT compensated only, 0 if not planned
    share = pd.Series(np.where(p["when"].str.startswith("Compensating"), P.OT_COMPENSATING_SHARE, 1.0),
                      index=p.action_id)
    acts_by_key = acts.set_index(["fix_id", "facility_id", "asset_class"]).action_id
    f = f[f.matched_on != "unmatched"].copy()
    f["action_id"] = acts_by_key.reindex(list(zip(f.fix_id, f.facility_id, f.asset_class))).values
    f["left"] = 1 - f.action_id.map(share).fillna(0.0)
    # Known-exploited exposure on critical assets (tier 3-4) that is still open after the plan
    kev_crit = f[f.kev & (f.criticality_inferred >= 3)]
    kev_crit_residual = (kev_crit.business_risk * kev_crit.left).sum()
    exposed = kev_crit[(kev_crit.left > 0) & (kev_crit.exposure >= 0.5)].asset_id.nunique()
    return dict(total_risk=total, removed=p.risk_removed.sum(), residual=total - p.risk_removed.sum(),
                exposed_critical_assets=exposed, kev_critical_residual=kev_crit_residual, effort=p.effort_hours.sum(),
                data_confidence=f.data_confidence.mean())


def compare(d, selected: list[str], weeks: int, a: Assumptions = Assumptions(), sites=None,
            w: P.Weights | None = None) -> pd.DataFrame:
    annual_loss = a.annual_incident_loss_gbp or d["incidents"].business_impact_gbp.sum() / 2
    base = evaluate(d, weeks, w)
    rows = [dict(option="Baseline (today's team and estate)", cost_gbp=0.0, **base, notes="")]
    runs = [[o] for o in selected] + ([selected] if len(selected) > 1 else [])
    for combo in runs:
        dd, cost, notes = d, 0.0, []
        for o in combo:
            dd, c, n = apply_option(dd, o, a, weeks, sites)
            cost += c
            notes.append(n)
        r = evaluate(dd, weeks, w)
        label = OPTIONS[combo[0]] if len(combo) == 1 else "Combined: " + " + ".join(combo)
        rows.append(dict(option=label, cost_gbp=cost, **r, notes="; ".join(notes)))
    t = pd.DataFrame(rows)
    # Compare residual risk against the baseline's residual risk, as a share of baseline total risk
    t["risk_reduction_vs_baseline"] = (base["residual"] - t.residual) / base["total_risk"]
    t["exposed_change"] = t.exposed_critical_assets - base["exposed_critical_assets"]
    t["kev_critical_change"] = (t.kev_critical_residual - base["kev_critical_residual"]) / base["kev_critical_residual"]
    t["risk_reduction_per_100k_gbp"] = np.where(t.cost_gbp > 0,
                                                 t.risk_reduction_vs_baseline / (t.cost_gbp / 1e5), np.nan)
    t["annual_loss_avoided_gbp"] = t.risk_reduction_vs_baseline * annual_loss
    t["payback_years"] = np.where(t.annual_loss_avoided_gbp > 0, t.cost_gbp / t.annual_loss_avoided_gbp, np.nan)
    t.attrs["annual_loss"] = annual_loss
    return t
