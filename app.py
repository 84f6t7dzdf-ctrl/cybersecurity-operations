"""Asterion risk prioritisation MVP — Streamlit front end.

Run:  streamlit run app.py
"""
import pandas as pd
import streamlit as st

from asterion import pipeline as P

st.set_page_config(page_title="Asterion risk prioritisation", layout="wide")


@st.cache_data
def _data():
    return P.load()


d = _data()

with st.sidebar:
    st.header("Model settings")
    st.caption("Weights are editable so stakeholders can see they are not arbitrary.")
    w = P.Weights(
        epss=st.slider("Weight: exploit probability (EPSS)", 0.0, 1.0, 0.40, 0.05),
        kev=st.slider("Weight: known exploited (CISA KEV)", 0.0, 1.0, 0.45, 0.05),
        cvss=st.slider("Weight: technical severity (CVSS)", 0.0, 1.0, 0.15, 0.05),
        act_now_threshold=st.slider("Act-now threshold (risk score)", 0.5, 5.0, 2.0, 0.25),
    )
    weeks = st.slider("Plan horizon (weeks)", 1, 12, 4)
    top_n = st.slider("Rows in top-N lists", 10, 50, 20, 5)
    st.divider()
    st.caption("All data is synthetic and shaped like Asterion's datasets. No client data.")

f, assets = P.score(d, w)
actions = P.build_actions(f, d)
p = P.plan(actions, d, weeks)
m = P.board_measures(f, actions, p)

st.title("Asterion Industrial Group: what to fix first")
st.caption(f"{m['open_findings']:,} open findings across {d['facilities'].shape[0]} facilities, "
           f"{len(assets):,} IT and OT assets. Data as of {P.TODAY:%d %b %Y}.")

tab_ba, tab_actions, tab_fac, tab_board, tab_dq, tab_method = st.tabs(
    ["Before / after", "Action plan", "Facility view", "Board measures", "Data quality", "Method"])

# --------------------------------------------------------------------------- #
with tab_ba:
    st.subheader("Same findings, two ways of ranking them")
    left, right = st.columns(2)
    show = ["asset_name", "facility_name", "cve_id", "cvss", "epss", "kev"]
    with left:
        st.markdown("**Before: sorted by CVSS severity** (how the queue is worked today)")
        b = f.sort_values(["cvss", "epss"], ascending=False).head(top_n)
        st.dataframe(b[show + ["rank_business"]].rename(columns={"rank_business": "business-risk rank"}),
                     hide_index=True, width="stretch")
        st.caption(f"Known-exploited in this list: **{int(b.kev.sum())} of {top_n}**. "
                   f"Median business-risk rank: **{int(b.rank_business.median()):,}**.")
    with right:
        st.markdown("**After: ranked by business risk**")
        a = f.sort_values("business_risk", ascending=False).head(top_n)
        st.dataframe(a[show + ["criticality_inferred", "business_risk", "disruption_cost_now_gbp",
                               "recommended_response", "rank_cvss"]].rename(columns={
            "criticality_inferred": "criticality", "disruption_cost_now_gbp": "fix cost now £",
            "rank_cvss": "CVSS rank"}), hide_index=True, width="stretch")
        st.caption(f"Known-exploited in this list: **{int(a.kev.sum())} of {top_n}**.")

    st.markdown("#### Back-test against 24 months of incidents")
    st.caption("Where did the vulnerabilities actually exploited in past incidents sit in each queue?")
    st.dataframe(P.backtest(f, d), hide_index=True)

    st.markdown("#### Recommended response across all findings")
    st.bar_chart(f.recommended_response.str.replace(r" \d\d \w\w\w$", "", regex=True).value_counts(),
                 horizontal=True)

# --------------------------------------------------------------------------- #
with tab_actions:
    st.subheader(f"{m['open_findings']:,} findings become {len(actions):,} fix actions")
    st.caption("One patch or firmware release often closes many findings. Actions are grouped by fix, facility "
               "and IT/OT, and linked to existing backlog items to avoid duplicate work.")
    st.dataframe(actions.head(top_n)[["action_id", "action", "response", "findings", "kev_findings",
                                      "risk_removed", "effort_hours", "disruption_cost_now_gbp",
                                      "next_shutdown", "data_confidence", "existing_work_items"]],
                 hide_index=True, width="stretch")

    st.markdown(f"#### {weeks}-week plan fitted to team capacity")
    cap = pd.DataFrame({"capacity_hours": p.attrs["capacity"], "unused_hours": p.attrs["unused"]})
    c1, c2, c3 = st.columns(3)
    c1.metric("Actions in plan", len(p))
    c2.metric("Effort (hours)", f"{m['planned_effort_hours']:,.0f}")
    c3.metric("Share of total risk removed", f"{m['planned_risk_reduction']:.0%}")
    st.dataframe(p, hide_index=True, width="stretch")
    st.caption("Capacity by skill (48 specialists, remediation hours only):")
    st.dataframe(cap, width="content")

# --------------------------------------------------------------------------- #
with tab_fac:
    st.subheader("Risk in operations language")
    fac = d["facilities"].set_index("facility_id")
    g = f[f.matched_on != "unmatched"].groupby("facility_id").agg(
        open_findings=("finding_id", "count"),
        known_exploited=("kev", "sum"),
        business_risk=("business_risk", "sum"),
        act_now=("recommended_response", lambda s: s.str.startswith(("Patch now", "Protect now")).sum()))
    g = fac[["facility_name", "downtime_cost_per_hour_gbp", "next_shutdown", "cost_estimate_confidence"]].join(
        g, how="right").sort_values("business_risk", ascending=False)
    st.dataframe(g.round(1), width="stretch")
    pick = st.selectbox("Facility", g.index, format_func=lambda x: fac.facility_name.get(x, x))
    ff = f[(f.facility_id == pick) & f.recommended_response.str.startswith(("Patch now", "Protect now"))]
    for r in ff.sort_values("business_risk", ascending=False).head(8).itertuples():
        app = f", supports *{r.supports_application}*" if isinstance(r.supports_application, str) else ""
        st.markdown(f"- **{r.asset_name}** ({r.equipment_type}{app}): {r.cve_id}"
                    f"{' (known exploited)' if r.kev else ''}. Fix needs ~{r.fix_downtime_hours:g}h downtime "
                    f"(≈ £{r.disruption_cost_now_gbp:,.0f} now). **{r.recommended_response}**.")
    po = P.possibly_affected_ot(d, assets)
    po = po[po.facility_id == pick]
    if len(po):
        st.warning(f"{len(po)} OT assets here have **unknown firmware** but match exploited or high-likelihood "
                   f"advisories for their equipment type. Treat as possibly affected; collect firmware data.")
        st.dataframe(po.head(15), hide_index=True)

# --------------------------------------------------------------------------- #
with tab_board:
    st.subheader("Measures for the board, COO and CFO")
    c = st.columns(4)
    c[0].metric("Critical assets with a known-exploited weakness",
                m["critical_assets_with_known_exploited_vuln"])
    c[1].metric("Facilities exposed", f"{m['facilities_with_exploited_exposure_on_critical_assets']} of "
                                      f"{len(d['facilities'])}")
    c[2].metric("Risk removed by top 20 actions", f"{m['share_of_risk_in_top_20_actions']:.0%}")
    c[3].metric(f"Risk removed by {weeks}-week plan", f"{m['planned_risk_reduction']:.0%}")
    rate = d["staff"].day_rate_gbp.mean() / 7.5
    cost = m["planned_effort_hours"] * rate
    st.markdown(f"The {weeks}-week plan uses **{m['planned_effort_hours']:,.0f} specialist hours** "
                f"(≈ £{cost:,.0f} at average day rates) with **no new hires**, and removes "
                f"**{m['planned_risk_reduction']:.0%}** of measured business risk.")
    curve = actions.sort_values("risk_per_hour", ascending=False)
    curve = pd.DataFrame({"cumulative effort (hours)": curve.effort_hours.cumsum().values,
                          "share of risk removed": (curve.risk_removed.cumsum() / f.business_risk.sum()).values})
    st.markdown("**Risk removed per hour of effort.** The curve flattens: past a point, more effort buys little.")
    st.line_chart(curve.iloc[::5], x="cumulative effort (hours)", y="share of risk removed")

# --------------------------------------------------------------------------- #
with tab_dq:
    st.subheader("Where data gaps distort decisions")
    st.dataframe(P.data_quality(assets, f), hide_index=True, width="stretch")
    c = st.columns(3)
    c[0].metric("Findings not matched to any asset", m["unmatched_findings"])
    c[1].metric("Criticality inferred, not rated", int((assets.criticality_source != "register").sum()))
    c[2].metric("OT assets with unknown firmware", int(((assets.asset_class == "OT") & assets.firmware.isna()).sum()))
    st.markdown("**How each finding was matched to an asset**")
    st.bar_chart(f.matched_on.value_counts(), horizontal=True)
    st.markdown("**Where each asset's criticality came from**")
    st.bar_chart(assets.criticality_source.value_counts(), horizontal=True)
    st.dataframe(f[f.matched_on == "unmatched"][["finding_id", "asset_ref", "scanner", "cve_id"]].head(50),
                 hide_index=True)

# --------------------------------------------------------------------------- #
with tab_method:
    st.markdown(open("docs/METHOD.md", encoding="utf-8").read())
