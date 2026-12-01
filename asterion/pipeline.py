"""Business-risk prioritisation pipeline.

load() -> match_assets() -> infer_criticality() -> score() -> build_actions() -> plan()

Every step keeps a `*_source` / confidence column so a reader can see *why* a
number is what it is, and where it rests on weak data.
"""
from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd

TODAY = pd.Timestamp("2026-12-01")
DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# Criticality tier (1 low .. 4 critical) -> business impact weight
IMPACT = {1: 1.0, 2: 3.0, 3: 6.0, 4: 10.0}
CRIT_CONFIDENCE = {"register": 1.0, "application register": 0.8, "network zone": 0.6,
                   "facility downtime cost": 0.5, "default (unrated)": 0.3}
# Share of an OT action's risk removed by a compensating control when no shutdown falls in the plan period
OT_COMPENSATING_SHARE = 0.5
CONTROL_CREDIT = {"effective": 0.30, "partially effective": 0.15, "unknown": 0.0}


@dataclass
class Weights:
    epss: float = 0.40
    kev: float = 0.45
    cvss: float = 0.15
    # risk score above which a finding needs action now (0-10 scale)
    act_now_threshold: float = 2.0
    schedule_threshold: float = 0.5
    # IT outage cost per hour per criticality tier when a fix needs a reboot
    it_outage_cost_per_tier: float = 2_500.0
    extra: dict = field(default_factory=dict)


def load(data_dir: Path = DATA_DIR) -> dict[str, pd.DataFrame]:
    if not (data_dir / "vulnerabilities.csv").exists():
        from .generate import generate, write
        write(generate(), data_dir)
    d = {p.stem: pd.read_csv(p) for p in data_dir.glob("*.csv")}
    for name, cols in {"it_assets": ["last_updated"], "ot_assets": ["last_updated"],
                       "facilities": ["next_shutdown"], "vulnerabilities": ["discovered"],
                       "controls": ["last_assessed"], "incidents": ["date"]}.items():
        for c in cols:
            d[name][c] = pd.to_datetime(d[name][c])
    return d


# --------------------------------------------------------------------------- #
# 1. Asset matching: one master asset table, findings linked with a confidence
# --------------------------------------------------------------------------- #
def _norm(x) -> str:
    return re.sub(r"[^A-Z0-9]", "", str(x).upper())


def asset_master(d: dict[str, pd.DataFrame]) -> pd.DataFrame:
    it = d["it_assets"].copy()
    it["asset_class"] = "IT"
    it["asset_name"] = it["hostname"]
    it["equipment_type"] = it["asset_type"]
    it["firmware"] = np.nan
    ot = d["ot_assets"].copy()
    ot["asset_class"] = "OT"
    ot["asset_id"] = ot["ot_tag"]
    ot["asset_name"] = ot["ot_tag"]
    ot["hostname"] = np.nan
    ot["business_unit"] = "Manufacturing"
    ot["owner"] = "OT Engineering"
    cols = ["asset_id", "asset_class", "asset_name", "hostname", "ip", "equipment_type", "facility_id",
            "segment_id", "business_unit", "owner", "criticality", "firmware", "last_updated"]
    return pd.concat([it[cols], ot[cols]], ignore_index=True)


def match_assets(findings: pd.DataFrame, assets: pd.DataFrame) -> pd.DataFrame:
    """Resolve each finding's asset_ref to a master asset_id.

    Order of trust: exact/normalised asset ID (1.0) > hostname (0.9) > IP (0.7,
    because IPs get reassigned). Anything else is left unmatched for clean-up.
    """
    by_id = dict(zip(assets.asset_id.map(_norm), assets.asset_id))
    by_host = dict(zip(assets.hostname.dropna().str.lower(), assets.loc[assets.hostname.notna(), "asset_id"]))
    by_ip = dict(zip(assets.ip, assets.asset_id))

    def resolve(ref: str):
        n = _norm(ref)
        if n in by_id:
            return by_id[n], 1.0, "asset ID"
        if str(ref).lower() in by_host:
            return by_host[str(ref).lower()], 0.9, "hostname"
        if ref in by_ip:
            return by_ip[ref], 0.7, "IP address"
        return None, 0.0, "unmatched"

    r = findings.asset_ref.map(resolve)
    out = findings.copy()
    out["asset_id"] = [x[0] for x in r]
    out["match_confidence"] = [x[1] for x in r]
    out["matched_on"] = [x[2] for x in r]
    return out


# --------------------------------------------------------------------------- #
# 2. Criticality: fill the 40% gap, never silently assume "low"
# --------------------------------------------------------------------------- #
def infer_criticality(assets: pd.DataFrame, d: dict[str, pd.DataFrame]) -> pd.DataFrame:
    a = assets.copy()
    apps = d["applications"]
    host_app = {}
    for row in apps.itertuples():
        for h in str(row.supporting_infrastructure).split(";"):
            h = h.strip().lower()
            if h and row.criticality > host_app.get(h, (0, ""))[0]:
                host_app[h] = (row.criticality, row.application)
    a["supports_application"] = a.hostname.str.lower().map(lambda h: host_app.get(h, (None, None))[1])
    app_crit = a.hostname.str.lower().map(lambda h: host_app.get(h, (np.nan,))[0])

    segs = d["network_segments"].set_index("segment_id")
    zone = a.segment_id.map(segs["zone"])
    fac_cost = a.facility_id.map(d["facilities"].set_index("facility_id")["downtime_cost_per_hour_gbp"])

    crit, src = [], []
    for i in range(len(a)):
        if pd.notna(a.criticality.iat[i]):
            crit.append(int(a.criticality.iat[i])); src.append("register")
        elif pd.notna(app_crit.iat[i]):
            crit.append(int(app_crit.iat[i])); src.append("application register")
        elif a.asset_class.iat[i] == "OT" and pd.notna(fac_cost.iat[i]):
            c = fac_cost.iat[i]
            crit.append(4 if c >= 150_000 else 3 if c >= 90_000 else 2); src.append("facility downtime cost")
        elif zone.iat[i] in ("DMZ", "Production IT"):
            crit.append(3); src.append("network zone")
        else:
            crit.append(2); src.append("default (unrated)")
    a["criticality_inferred"] = crit
    a["criticality_source"] = src
    a["zone"] = zone
    return a


# --------------------------------------------------------------------------- #
# 3. Score: impact x likelihood x exposure, less proven controls
# --------------------------------------------------------------------------- #
def _control_credit(d) -> pd.Series:
    c = d["controls"].copy()
    c["credit"] = c.effectiveness.map(CONTROL_CREDIT)
    # Controls not assessed in the last 18 months only get half credit
    stale = c.last_assessed < TODAY - pd.Timedelta(days=540)
    c.loc[stale, "credit"] *= 0.5
    return c.groupby("segment_id")["credit"].sum().clip(upper=0.6)


def score(d: dict[str, pd.DataFrame], w: Weights | None = None) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Returns (scored findings, enriched asset master)."""
    w = w or Weights()
    assets = infer_criticality(asset_master(d), d)
    f = match_assets(d["vulnerabilities"], assets)
    f = f.merge(d["cve_catalogue"][["cve_id", "cvss", "epss", "kev", "fix_id", "product"]], on="cve_id", how="left")
    f = f.merge(assets.drop(columns=["criticality"]), on="asset_id", how="left")
    segs = d["network_segments"].set_index("segment_id")
    f["internet_exposed"] = f.segment_id.map(segs["internet_exposed"]).fillna(False).astype(bool)
    f["separated_from_it"] = f.segment_id.map(segs["separated_from_it"]).fillna(True).astype(bool)
    fac = d["facilities"].set_index("facility_id")
    f["facility_name"] = f.facility_id.map(fac["facility_name"]).fillna(f.facility_id)

    # Likelihood (0-1)
    f["likelihood"] = (w.epss * f.epss + w.kev * f.kev.astype(float) + w.cvss * f.cvss / 10).clip(0, 1)
    # Exposure (0-1)
    exp = np.select(
        [f.internet_exposed, (f.asset_class == "OT") & ~f.separated_from_it, f.zone == "Production IT",
         f.asset_class == "OT"],
        [1.0, 0.8, 0.6, 0.35], default=0.5)
    f["exposure"] = exp
    f["control_credit"] = f.segment_id.map(_control_credit(d)).fillna(0.0)
    crit = f.criticality_inferred.fillna(2).astype(int)
    f["impact"] = crit.map(IMPACT)
    f["business_risk"] = (f.impact * f.likelihood * f.exposure * (1 - f.control_credit)).round(3)

    # Data confidence: how much to trust this score
    age = (TODAY - f.last_updated).dt.days.fillna(999)
    fresh = np.select([age <= 45, age <= 90], [1.0, 0.8], default=0.6)
    f["data_confidence"] = (f.match_confidence.replace(0, 0.2)
                            * f.criticality_source.map(CRIT_CONFIDENCE).fillna(0.3) * fresh).round(2)

    # Disruption cost of fixing it now vs at the next planned shutdown
    otypes = {"PLC": 4, "HMI": 2, "SCADA server": 6, "Engineering workstation": 1, "Robot controller": 8,
              "Historian": 2}
    f["fix_downtime_hours"] = np.where(f.asset_class == "OT", f.equipment_type.map(otypes).fillna(4),
                                       np.where(f.equipment_type == "Workstation", 0.0, 1.0))
    fac_cost = f.facility_id.map(fac["downtime_cost_per_hour_gbp"]).fillna(0)
    f["disruption_cost_now_gbp"] = np.where(
        f.asset_class == "OT", f.fix_downtime_hours * fac_cost,
        f.fix_downtime_hours * crit * w.it_outage_cost_per_tier).round(0)
    f["next_shutdown"] = f.facility_id.map(fac["next_shutdown"])

    f["recommended_response"] = f.apply(lambda r: _respond(r, w), axis=1)
    f["rank_cvss"] = f.cvss.rank(ascending=False, method="first").astype(int)
    f["rank_business"] = f.business_risk.rank(ascending=False, method="first").astype(int)
    return f, assets


def _respond(r, w: Weights) -> str:
    if r.matched_on == "unmatched":
        return "Identify asset (not in any inventory)"
    if r.business_risk >= w.act_now_threshold:
        if r.asset_class == "OT" and r.disruption_cost_now_gbp > 0:
            when = r.next_shutdown.strftime("%d %b") if pd.notna(r.next_shutdown) else "next window"
            return f"Protect now, patch at shutdown {when}"
        return "Patch now"
    if r.business_risk >= w.schedule_threshold:
        return "Schedule (next patch cycle / window)"
    if r.disruption_cost_now_gbp > 50_000:
        return "Accept and record (fix cost > risk)"
    return "Schedule (routine)"


# --------------------------------------------------------------------------- #
# 4. Actions: group findings by the fix that closes them
# --------------------------------------------------------------------------- #
def build_actions(f: pd.DataFrame, d: dict[str, pd.DataFrame]) -> pd.DataFrame:
    m = f[f.matched_on != "unmatched"].copy()
    m["urgent"] = m.recommended_response.str.startswith(("Patch now", "Protect now"))
    g = m.groupby(["fix_id", "facility_id", "asset_class"], dropna=False)
    a = g.agg(findings=("finding_id", "count"), assets=("asset_id", "nunique"), cves=("cve_id", "nunique"),
              product=("product", "first"), facility_name=("facility_name", "first"),
              risk_removed=("business_risk", "sum"), kev_findings=("kev", "sum"),
              urgent_findings=("urgent", "sum"),
              disruption_cost_now_gbp=("disruption_cost_now_gbp", "max"),
              next_shutdown=("next_shutdown", "first"),
              data_confidence=("data_confidence", "mean"),
              applications=("supports_application", lambda s: ", ".join(sorted(set(s.dropna()))[:3]))).reset_index()
    per_asset = np.where(a.asset_class == "OT", 3.0, 0.75)
    a["effort_hours"] = (a.assets * per_asset + 2).round(1)  # +2h change/test overhead per action
    a["skill"] = np.where(a.asset_class == "OT", "OT engineering", "IT patching")
    a["risk_per_hour"] = (a.risk_removed / a.effort_hours).round(3)
    a["response"] = np.where(a.urgent_findings == 0, "Schedule",
                             np.where((a.asset_class == "OT"), "Protect now, patch at shutdown", "Patch now"))
    a["action"] = ("Apply " + a.fix_id + " (" + a["product"].astype(str) + ") on " + a.assets.astype(str)
                   + " assets at " + a.facility_name.astype(str))
    # Link to existing remediation backlog so we don't create duplicate work
    bl = d["remediation_backlog"].merge(d["cve_catalogue"][["cve_id", "fix_id"]], on="cve_id")
    existing = bl.groupby("fix_id").work_item_id.apply(lambda s: ", ".join(s[:3]))
    a["existing_work_items"] = a.fix_id.map(existing).fillna("")
    a = a.sort_values("risk_removed", ascending=False).reset_index(drop=True)
    a.insert(0, "action_id", [f"ACT-{i + 1:03d}" for i in range(len(a))])
    return a


# --------------------------------------------------------------------------- #
# 5. Plan: fit actions to the team's real capacity
# --------------------------------------------------------------------------- #
def plan(actions: pd.DataFrame, d: dict[str, pd.DataFrame], weeks: int = 4) -> pd.DataFrame:
    cap = (d["staff"].groupby("skill").remediation_hours_per_week.sum() * weeks).to_dict()
    left = dict(cap)
    rows = []
    for r in actions.sort_values("risk_per_hour", ascending=False).itertuples():
        if left.get(r.skill, 0) >= r.effort_hours:
            left[r.skill] -= r.effort_hours
            removed = r.risk_removed
            if r.asset_class == "OT" and pd.notna(r.next_shutdown) and \
                    r.next_shutdown <= TODAY + pd.Timedelta(weeks=weeks):
                when = f"Shutdown {r.next_shutdown:%d %b}"
            elif r.asset_class == "OT":
                # No shutdown in the plan period: a compensating control only removes part of the risk
                when = "Compensating control now; patch at next shutdown"
                removed = r.risk_removed * OT_COMPENSATING_SHARE
            else:
                when = "Within plan period"
            rows.append(dict(action_id=r.action_id, action=r.action, skill=r.skill, effort_hours=r.effort_hours,
                             risk_removed=round(removed, 3), when=when))
    p = pd.DataFrame(rows, columns=["action_id", "action", "skill", "effort_hours", "risk_removed", "when"])
    p.attrs["capacity"] = cap
    p.attrs["unused"] = left
    return p


# --------------------------------------------------------------------------- #
# 6. Data quality scorecard + board measures + back-test
# --------------------------------------------------------------------------- #
def data_quality(assets: pd.DataFrame, f: pd.DataFrame) -> pd.DataFrame:
    a = assets.copy()
    a["has_owner"] = a.owner.notna()
    a["has_rating"] = a.criticality.notna()
    a["firmware_known"] = np.where(a.asset_class == "OT", a.firmware.notna(), np.nan)
    a["stale_90d"] = (TODAY - a.last_updated).dt.days > 90
    dq = a.groupby("business_unit").agg(assets=("asset_id", "count"), owner_coverage=("has_owner", "mean"),
                                        criticality_coverage=("has_rating", "mean"),
                                        ot_firmware_known=("firmware_known", "mean"),
                                        stale_over_90_days=("stale_90d", "mean"))
    fm = f.dropna(subset=["business_unit"]).groupby("business_unit").match_confidence.apply(lambda s: (s == 1.0).mean())
    dq["findings_matched_on_id"] = fm
    return dq.round(2).reset_index()


def possibly_affected_ot(d: dict[str, pd.DataFrame], assets: pd.DataFrame) -> pd.DataFrame:
    """OT assets with unknown firmware whose equipment type has a known-exploited or high-EPSS advisory."""
    ot = assets[(assets.asset_class == "OT") & assets.firmware.isna()]
    adv = d["cve_catalogue"]
    adv = adv[(adv.applies_to == "OT") & (adv.kev | (adv.epss > 0.2))]
    m = ot.merge(adv[["cve_id", "product", "kev", "epss"]], left_on="equipment_type", right_on="product")
    return m.groupby(["asset_id", "facility_id", "equipment_type"]).agg(
        advisories=("cve_id", "nunique"), any_kev=("kev", "max")).reset_index().sort_values(
        ["any_kev", "advisories"], ascending=False)


def backtest(f: pd.DataFrame, d: dict[str, pd.DataFrame]) -> pd.DataFrame:
    """Where did CVEs exploited in past incidents rank, under CVSS vs business risk?"""
    inc = set(d["incidents"].exploited_cve)
    best = f[f.cve_id.isin(inc)].groupby("cve_id").agg(rank_cvss=("rank_cvss", "min"),
                                                       rank_business=("rank_business", "min"))
    n = len(f)
    return pd.DataFrame({
        "method": ["CVSS severity", "Business risk"],
        "incident CVEs in top 100": [(best.rank_cvss <= 100).sum(), (best.rank_business <= 100).sum()],
        "incident CVEs in top 500": [(best.rank_cvss <= 500).sum(), (best.rank_business <= 500).sum()],
        "median rank": [int(best.rank_cvss.median()), int(best.rank_business.median())],
        "of findings": [n, n],
    })


def board_measures(f: pd.DataFrame, actions: pd.DataFrame, p: pd.DataFrame) -> dict:
    crit_kev = f[(f.criticality_inferred >= 4) & f.kev & (f.matched_on != "unmatched")]
    total = f.business_risk.sum()
    return {
        "open_findings": len(f),
        "actions": len(actions),
        "facilities_with_exploited_exposure_on_critical_assets": crit_kev.facility_id.nunique(),
        "critical_assets_with_known_exploited_vuln": crit_kev.asset_id.nunique(),
        "share_of_risk_in_top_20_actions": round(actions.head(20).risk_removed.sum() / total, 3),
        "planned_risk_reduction": round(p.risk_removed.sum() / total, 3) if len(p) else 0.0,
        "planned_effort_hours": float(p.effort_hours.sum()) if len(p) else 0.0,
        "unmatched_findings": int((f.matched_on == "unmatched").sum()),
    }
