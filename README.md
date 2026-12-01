# cybersecurity-operations

**A security operations team is overwhelmed by vulnerability alerts and cannot decide what to fix first.**

This repository holds a minimum viable application for the Asterion Industrial Group case. It turns ~4,000 open
vulnerability findings (a scaled-down copy of Asterion's 18,000) into a short list of fix actions, ranked by
**business risk** and fitted to the security team's actual capacity. It describes risk in terms that the CISO,
COO and CFO can act on.

> All data is **synthetic**. It mirrors the structure and the data quality problems of the datasets the CISO
> described. This repository is public: never commit real client data to it.

## Quick start

```bash
pip install -r requirements.txt
streamlit run app.py          # opens http://localhost:8501
pytest -q                     # 7 tests
python -m asterion.generate   # regenerate data/ (optional; --seed N for a different estate)
```

## What the demo shows

| Tab | Question it answers | Audience |
|---|---|---|
| **Before / after** | The top 20 by CVSS (today's queue) next to the top 20 by business risk, plus a back-test against past incidents | CISO, everyone |
| **Action plan** | ~4,000 findings → grouped fix actions → a 4-week plan within the 48 specialists' capacity | Security ops |
| **Facility view** | "Stuttgart: these PLCs have known-exploited weaknesses. Patching costs ~£740k now, or ~£0 at the 13 Dec shutdown. Protect now, patch then." | COO, plant managers |
| **Board measures** | Critical assets with known-exploited weaknesses, risk removed per hour and per £, the diminishing-returns curve | Board, CFO |
| **Investment what-if** | Pick options (OT segmentation at chosen sites, 2 contractors, an inventory clean-up tool, extra OT windows). For each one, and combined: cost, risk reduction against the baseline plan, change in known-exploited risk on critical assets, risk reduction per £100k and payback. **All assumptions are illustrative and editable.** | CFO, board |
| **Data quality** | Owner and criticality coverage, ID match rate, stale records and OT firmware gaps, by business unit | CISO |
| **Method** | How the score works and its assumptions ([docs/METHOD.md](docs/METHOD.md)) | Anyone challenging it |

## 5-minute demo script

1. **Before / after.** On the left is how the team works today: the top 20 by CVSS. Few of them are known to be
   exploited, and they rank in the hundreds or thousands by business risk. On the right, every item is tied to a
   facility, a downtime cost and a recommended response.
2. **Back-test.** The vulnerabilities used in past incidents sit at a median rank of about 1,100 under CVSS and
   about 60 under business risk. *The CVSS queue was keeping the team busy on the wrong things.*
3. **Action plan.** Thousands of findings collapse into grouped fixes. The 4-week plan removes about 41% of
   measured risk with the current team and no new hires.
4. **Facility view (Stuttgart).** For OT, the answer is "protect now, patch at the 13 Dec shutdown", not
   "patch now and lose £740k of production". This addresses the COO's proportionality concern.
5. **Board measures.** The diminishing-returns curve gives the CFO a way to judge future spend by the risk it removes.
6. **Investment what-if.** On this synthetic data, the inventory clean-up tool and 2 contractors give the most risk
   reduction per £. Extra OT shutdowns cost a lot for little gain. This is how the CFO can test any future
   request: show the risk it removes and how long it takes to pay back.
7. **Data quality.** The scorecard shows where inventory gaps make the ranking less certain, so the next
   investment can go into fixing the data.
8. Move the **sidebar weights** live to show the ranking is transparent and can be challenged.

## Structure

```
asterion/generate.py   synthetic Asterion-shaped data with the CISO's data quality problems built in
asterion/scenarios.py  investment what-if: apply an option to the data, re-run, compare with baseline
asterion/pipeline.py   match → infer criticality → score → actions → capacity plan → measures
app.py                 Streamlit UI
data/                  generated CSVs (facilities, segments, controls, IT/OT assets, applications,
                       CVE catalogue with EPSS/KEV, vulnerabilities, backlog, staff, incidents)
docs/METHOD.md         scoring method and assumptions
tests/                 pytest
```

## Datasets used, from the CISO's list

IT and OT inventories, vulnerability records, business application register, network inventory, security controls
register, incident history, manufacturing schedules, operational impact data, remediation backlog and
cybersecurity resources. Public data (CVSS, EPSS, CISA KEV, vendor advisories) is represented by a synthetic
CVE catalogue so the demo runs offline.
**Not in the MVP:** security alerts (14k a week) and the third-party register.

## Next steps after the MVP
* Replace the synthetic CVE catalogue with live CISA KEV and FIRST EPSS feeds
* Pilot at one or two facilities using real exports
* Add SOC alert triage that uses the same asset and criticality map
* Add supplier access paths from the third-party register
