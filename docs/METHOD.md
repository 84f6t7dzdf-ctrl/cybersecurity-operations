## Method

**The problem.** Asterion does not have too many alerts. It has no shared, business-based way to decide
which risk to reduce, what the fix will cost in disruption, and whether the fix worked.
This tool ranks every open finding by **business risk**, not by technical severity alone.

### Score

`business risk = impact × likelihood × exposure × (1 − control credit)`

| Part | What it uses | Notes |
|---|---|---|
| **Impact** | Asset criticality tier 1–4, mapped to weights 1 / 3 / 6 / 10 | See criticality inference below |
| **Likelihood** | 0.40 × EPSS + 0.45 × CISA KEV + 0.15 × CVSS/10 | Weights can be changed in the sidebar |
| **Exposure** | Internet-facing 1.0; OT on a flat network (not separated from IT) 0.8; production IT 0.6; corporate 0.5; separated OT 0.35 | From the network inventory |
| **Control credit** | Effective control 0.30, partially effective 0.15, **unknown 0**; half credit if not assessed in the last 18 months; capped at 0.6 | From the controls register |

### Data gaps handled explicitly
* **Inconsistent asset IDs.** Each finding is matched to an asset on its normalised asset ID (confidence 1.0),
  then its hostname (0.9), then its IP address (0.7). Findings that still don't match are labelled
  *Identify asset* and go on a clean-up list.
* **40% of assets have no criticality rating.** Missing ratings are filled in this order: the application
  register (the most critical application the host supports), then the facility's downtime cost (for OT),
  then the network zone. Anything left gets a default of 2, never "low". Every asset shows where its
  rating came from.
* **20% of OT assets have unknown firmware.** Scanners can't see these assets, so the facility view lists
  OT assets whose equipment type has known-exploited or high-EPSS advisories as *possibly affected*.
* **Data refreshed at different speeds.** Each finding has a *data confidence* value: match confidence ×
  criticality-source confidence × freshness (1.0 if the asset record is ≤ 45 days old, 0.8 if ≤ 90 days, 0.6 otherwise).

### Disruption cost and response
* OT: fix downtime hours by equipment type × the facility's downtime cost per hour. IT: a reboot hour ×
  £2,500 × criticality tier.
* **Patch now**: the risk is above the act-now threshold and the fix can be done cheaply now.
* **Protect now, patch at shutdown**: the risk is above the threshold but it's an OT asset that needs
  downtime. Apply a compensating control now (segmentation, monitoring) and patch at the next planned shutdown.
* **Schedule**: medium risk.
* **Accept and record**: low risk and a fix that would cost more than £50k in disruption.

### Actions and plan
Findings are grouped into **actions** by the fix that closes them (patch or firmware release) × facility × IT/OT,
and linked to existing items in the remediation backlog. The plan works through the actions with the most
risk removed per specialist hour first, until each skill's actual remediation capacity for the plan period
is used up.

### Validation
A back-test checks where vulnerabilities exploited in the last 24 months of incidents would have ranked
under each method.

### Out of scope for the MVP
SOC alert triage (14k a week), the supplier register, live scanner connections, automated ticketing,
financial risk quantification (FAIR) and machine learning.
