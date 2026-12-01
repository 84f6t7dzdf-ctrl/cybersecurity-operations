import pandas as pd
import pytest

from asterion import pipeline as P
from asterion.generate import generate


@pytest.fixture(scope="module")
def d(tmp_path_factory):
    out = tmp_path_factory.mktemp("data")
    from asterion.generate import write
    write(generate(seed=7), out)
    return P.load(out)


@pytest.fixture(scope="module")
def scored(d):
    return P.score(d)


def test_matching_handles_inconsistent_ids():
    assets = pd.DataFrame({"asset_id": ["IT-000001", "BHM/PLC/0001"], "hostname": ["bhm-win-00001", None],
                           "ip": ["10.0.0.1", "172.16.0.1"]})
    f = pd.DataFrame({"asset_ref": ["it000001", "BHM-WIN-00001", "172.16.0.1", "BHMPLC0001", "nope"]})
    m = P.match_assets(f, assets)
    assert m.asset_id.tolist()[:4] == ["IT-000001", "IT-000001", "BHM/PLC/0001", "BHM/PLC/0001"]
    assert pd.isna(m.asset_id.iloc[4])
    assert m.matched_on.tolist() == ["asset ID", "hostname", "IP address", "asset ID", "unmatched"]


def test_every_asset_gets_a_criticality_with_a_source(scored):
    _, assets = scored
    assert assets.criticality_inferred.notna().all()
    assert set(assets.criticality_source) <= set(P.CRIT_CONFIDENCE)
    # Unrated assets are never silently treated as lowest tier
    assert (assets.loc[assets.criticality_source != "register", "criticality_inferred"] >= 2).all()


def test_known_exploited_outranks_unexploited_all_else_equal(scored):
    f, _ = scored
    top = f.nsmallest(50, "rank_business")
    assert top.kev.mean() > f.kev.mean() * 3


def test_unknown_control_effectiveness_gets_no_credit():
    assert P.CONTROL_CREDIT["unknown"] == 0.0


def test_plan_respects_capacity(d, scored):
    f, _ = scored
    acts = P.build_actions(f, d)
    p = P.plan(acts, d, weeks=4)
    for skill, used in p.groupby("skill").effort_hours.sum().items():
        assert used <= p.attrs["capacity"][skill] + 1e-6


def test_business_ranking_beats_cvss_on_past_incidents(d, scored):
    f, _ = scored
    bt = P.backtest(f, d).set_index("method")
    assert bt.loc["Business risk", "median rank"] < bt.loc["CVSS severity", "median rank"]


def test_investment_options_vs_baseline(d):
    from asterion import scenarios as S
    t = S.compare(d, ["segmentation", "contractors", "windows"], weeks=4, sites=["FAC-MTY"])
    assert t.option.iloc[0].startswith("Baseline")
    assert t.risk_reduction_vs_baseline.iloc[0] == 0
    # Each option costs money and does not increase residual risk
    assert (t.cost_gbp.iloc[1:] > 0).all()
    assert (t.residual.iloc[1:] <= t.residual.iloc[0] + 1e-9).all()
    # Combined row present when more than one option is chosen
    assert t.option.iloc[-1].startswith("Combined")
