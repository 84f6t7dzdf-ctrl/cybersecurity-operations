"""Generate a synthetic, Asterion-shaped dataset.

Everything here is made up. It mirrors the structure of the datasets the CISO
listed, at a smaller scale, and deliberately reproduces their quality problems:

* ~15% of IT assets have no business owner
* ~40% of assets have no criticality rating
* ~20% of OT assets have no firmware version recorded
* vulnerability records refer to assets by inconsistent identifiers
  (asset ID in another format, hostname in another case, or IP address)
* asset inventories are refreshed monthly, vulnerabilities daily
* some security controls have unknown effectiveness

Run:  python -m asterion.generate  [--out data] [--seed 7]
"""
from __future__ import annotations

import argparse
import datetime as dt
from pathlib import Path

import numpy as np
import pandas as pd

TODAY = dt.date(2026, 12, 1)

FACILITIES = [
    # id, name, country, downtime cost £/hour, days to next planned shutdown, window hours
    ("FAC-STU", "Stuttgart Precision Components", "DE", 185_000, 12, 16),
    ("FAC-LYO", "Lyon Turbine Assembly", "FR", 140_000, 41, 24),
    ("FAC-BHM", "Birmingham Castings", "UK", 95_000, 6, 12),
    ("FAC-OHI", "Ohio Fabrication", "US", 120_000, 27, 20),
    ("FAC-MTY", "Monterrey Machining (acquired 2024)", "MX", 60_000, 55, 12),
    ("FAC-SUZ", "Suzhou Electronics (acquired 2023)", "CN", 110_000, 19, 16),
]
BUSINESS_UNITS = ["Aerospace", "Energy", "Industrial Systems", "Corporate"]
ACQUIRED = {"FAC-MTY", "FAC-SUZ"}

OT_TYPES = [
    # equipment type, vendor, fix effort hours, downtime hours to patch
    ("PLC", "Sigma Automation", 3, 4),
    ("HMI", "Sigma Automation", 2, 2),
    ("SCADA server", "Norland Controls", 4, 6),
    ("Engineering workstation", "Generic", 1.5, 1),
    ("Robot controller", "Kuroda Robotics", 3, 8),
    ("Historian", "Norland Controls", 2, 2),
]
IT_TYPES = [
    ("Windows server", "Windows Server 2019"),
    ("Windows server", "Windows Server 2022"),
    ("Linux server", "RHEL 8"),
    ("Linux server", "Ubuntu 22.04"),
    ("Workstation", "Windows 11"),
    ("Workstation", "Windows 10"),
    ("Network appliance", "VPN gateway OS"),
    ("Web server", "RHEL 8"),
]
SKILL_FOR_CLASS = {"IT": "IT patching", "OT": "OT engineering"}


def _cve(rng, year_lo=2019, year_hi=2026):
    return f"CVE-{rng.integers(year_lo, year_hi + 1)}-{rng.integers(10000, 49999)}"


def generate(seed: int = 7, n_it: int = 3000, n_ot: int = 900, n_findings: int = 4000) -> dict[str, pd.DataFrame]:
    rng = np.random.default_rng(seed)
    out: dict[str, pd.DataFrame] = {}

    # --- Facilities: operational impact + manufacturing schedule -------------
    fac = pd.DataFrame(FACILITIES, columns=["facility_id", "facility_name", "country",
                                            "downtime_cost_per_hour_gbp", "_days", "window_hours"])
    fac["next_shutdown"] = [TODAY + dt.timedelta(days=int(d)) for d in fac["_days"]]
    fac["cost_estimate_confidence"] = ["high", "high", "medium", "medium", "low", "medium"]
    out["facilities"] = fac.drop(columns="_days")

    # --- Network segments -------------------------------------------------------
    segs = []
    for f in fac.facility_id:
        for zone, n in [("Corporate", 4), ("DMZ", 1), ("Production IT", 2), ("OT cell", 5)]:
            for i in range(n):
                exposed = zone == "DMZ" or (zone == "Corporate" and rng.random() < 0.1)
                # Acquired sites often have flat networks: OT not separated from IT
                separated = zone != "OT cell" or rng.random() > (0.6 if f in ACQUIRED else 0.15)
                segs.append(dict(segment_id=f"SEG-{f[4:]}-{zone[:2].upper()}{i}", facility_id=f, zone=zone,
                                 internet_exposed=exposed, separated_from_it=separated))
    for i in range(2):
        segs.append(dict(segment_id=f"SEG-CLOUD-{i}", facility_id="CLOUD", zone="Cloud",
                         internet_exposed=True, separated_from_it=True))
    segs = pd.DataFrame(segs)
    out["network_segments"] = segs

    # --- Security controls register --------------------------------------------
    ctrls = []
    for s in segs.itertuples():
        for ctype in ["Firewall / segmentation", "EDR", "Network monitoring", "Application allowlisting"]:
            if ctype == "EDR" and s.zone == "OT cell":
                continue
            if rng.random() < 0.7:
                eff = rng.choice(["effective", "partially effective", "unknown"], p=[0.45, 0.25, 0.30])
                last = TODAY - dt.timedelta(days=int(rng.integers(20, 700)))
                ctrls.append(dict(control_id=f"CTL-{len(ctrls):04d}", segment_id=s.segment_id, control_type=ctype,
                                  effectiveness=eff, last_assessed=last))
    out["controls"] = pd.DataFrame(ctrls)

    # --- IT asset inventory ----------------------------------------------------
    it = []
    it_segs = segs[segs.zone.isin(["Corporate", "DMZ", "Production IT", "Cloud"])]
    for i in range(n_it):
        s = it_segs.iloc[rng.integers(len(it_segs))]
        t, os_ = IT_TYPES[rng.integers(len(IT_TYPES))]
        if s.zone == "DMZ":
            t, os_ = ("Web server", "RHEL 8") if rng.random() < 0.6 else ("Network appliance", "VPN gateway OS")
        fac_id = s.facility_id
        it.append(dict(
            asset_id=f"IT-{i:06d}",
            hostname=f"{(fac_id[4:] if fac_id != 'CLOUD' else 'AZ').lower()}-{t.split()[0][:3].lower()}-{i:05d}",
            ip=f"10.{rng.integers(1, 250)}.{rng.integers(0, 255)}.{rng.integers(1, 254)}",
            asset_type=t, operating_system=os_, facility_id=fac_id, segment_id=s.segment_id,
            business_unit=rng.choice(BUSINESS_UNITS),
            owner=None if rng.random() < 0.15 else f"owner{rng.integers(1, 400):03d}@asterion.example",
            criticality=None if rng.random() < 0.40 else int(rng.choice([1, 2, 3, 4], p=[0.35, 0.35, 0.2, 0.1])),
            last_updated=TODAY - dt.timedelta(days=int(rng.integers(1, 120))),
        ))
    it = pd.DataFrame(it)
    out["it_assets"] = it

    # --- OT asset inventory (different ID scheme, no hostname) -----------------
    ot = []
    ot_segs = segs[segs.zone == "OT cell"]
    for i in range(n_ot):
        s = ot_segs.iloc[rng.integers(len(ot_segs))]
        etype, vendor, _, _ = OT_TYPES[rng.integers(len(OT_TYPES))]
        ot.append(dict(
            ot_tag=f"{s.facility_id[4:]}/{etype[:3].upper()}/{i:04d}",
            serial=f"SN{rng.integers(10**7, 10**8)}",
            ip=f"172.{rng.integers(16, 31)}.{rng.integers(0, 255)}.{rng.integers(1, 254)}",
            equipment_type=etype, vendor=vendor, facility_id=s.facility_id, segment_id=s.segment_id,
            firmware=None if rng.random() < 0.20 else f"v{rng.integers(2, 5)}.{rng.integers(0, 9)}",
            operational_status=rng.choice(["running", "running", "running", "standby"]),
            criticality=None if rng.random() < 0.40 else int(rng.choice([2, 3, 4], p=[0.3, 0.4, 0.3])),
            last_updated=TODAY - dt.timedelta(days=int(rng.integers(10, 200))),
        ))
    ot = pd.DataFrame(ot)
    out["ot_assets"] = ot

    # --- Business application register ----------------------------------------
    apps = []
    functions = ["Manufacturing execution", "ERP", "Quality management", "Supply chain", "Engineering PLM",
                 "Finance", "HR", "Email & collaboration", "Customer portal", "Warehouse management"]
    for i in range(80):
        func = functions[i % len(functions)]
        crit = {"Manufacturing execution": 4, "ERP": 4, "Supply chain": 3, "Quality management": 3,
                "Engineering PLM": 3, "Customer portal": 3, "Warehouse management": 3}.get(func, 2)
        hosts = it.sample(int(rng.integers(3, 12)), random_state=int(rng.integers(1e9)))["hostname"]
        # Register is maintained by hand: hostnames often in upper case
        hosts = [h.upper() if rng.random() < 0.5 else h for h in hosts]
        apps.append(dict(app_id=f"APP-{i:03d}", application=f"{func} #{i // len(functions) + 1}",
                         business_function=func, criticality=crit,
                         business_owner=f"bo{rng.integers(1, 60):02d}@asterion.example",
                         supporting_infrastructure=";".join(hosts)))
    out["applications"] = pd.DataFrame(apps)

    # --- CVE catalogue (stands in for NVD/CVSS + EPSS + CISA KEV + advisories) --
    cves = []
    for i in range(400):
        target = "OT" if i < 70 else "IT"
        kev = rng.random() < (0.10 if target == "IT" else 0.08)
        epss = float(np.clip(rng.beta(0.4, 6) + (0.5 if kev else 0), 0.0005, 0.97))
        cvss = round(float(np.clip(rng.normal(7.4 if kev else 6.3, 1.4), 2.0, 10.0)), 1)
        if target == "OT":
            etype, vendor, _, _ = OT_TYPES[i % len(OT_TYPES)]
            product = etype
            affected = ";".join(sorted({f"v{rng.integers(2, 5)}.{x}" for x in rng.integers(0, 9, 3)}))
        else:
            t, os_ = IT_TYPES[i % len(IT_TYPES)]
            vendor, product, affected = "various", os_, ""
        cves.append(dict(cve_id=_cve(rng), applies_to=target, vendor=vendor, product=product,
                         affected_firmware=affected, cvss=cvss, epss=round(epss, 4), kev=kev,
                         patch_available=rng.random() < (0.9 if target == "IT" else 0.65),
                         fix_id=None))
    cves = pd.DataFrame(cves).drop_duplicates("cve_id").reset_index(drop=True)
    # One fix (cumulative update / firmware release) closes several CVEs
    cves["fix_id"] = [f"FIX-{p[:3].upper()}-{(i // 4):03d}" for i, p in enumerate(cves["product"])]
    out["cve_catalogue"] = cves

    # --- Vulnerability findings (from three scanners, inconsistent asset refs) --
    it_cves = cves[cves.applies_to == "IT"]
    ot_cves = cves[cves.applies_to == "OT"]
    findings = []
    n_it_f = int(n_findings * 0.8)
    for _ in range(n_it_f):
        a = it.iloc[rng.integers(len(it))]
        pool = it_cves[it_cves["product"] == a.operating_system]
        c = (pool if len(pool) else it_cves).sample(1, random_state=int(rng.integers(1e9))).iloc[0]
        r = rng.random()
        if r < 0.45:
            ref, scanner = a.asset_id, "ScannerA"
        elif r < 0.65:
            ref, scanner = a.asset_id.replace("-", "").lower(), "ScannerB"  # different ID format
        elif r < 0.85:
            ref, scanner = a.hostname.upper(), "ScannerB"
        elif r < 0.97:
            ref, scanner = a.ip, "ScannerC"
        else:
            ref, scanner = f"unknown-host-{rng.integers(1e5)}", "ScannerC"  # not in any inventory
        findings.append(dict(asset_ref=ref, scanner=scanner, cve_id=c.cve_id))
    # OT findings exist only where firmware is known; unknown firmware is invisible to scanners
    for _ in range(n_findings - n_it_f):
        a = ot.iloc[rng.integers(len(ot))]
        if pd.isna(a.firmware):
            continue
        pool = ot_cves[ot_cves["product"] == a.equipment_type]
        if not len(pool):
            continue
        c = pool.sample(1, random_state=int(rng.integers(1e9))).iloc[0]
        ref = a.ot_tag if rng.random() < 0.6 else a.ip
        findings.append(dict(asset_ref=ref, scanner="OT passive monitor", cve_id=c.cve_id))
    f = pd.DataFrame(findings)
    f = f.merge(cves[["cve_id", "cvss", "patch_available"]], on="cve_id")
    f["severity"] = pd.cut(f.cvss, [0, 3.9, 6.9, 8.9, 10], labels=["Low", "Medium", "High", "Critical"]).astype(str)
    f["discovered"] = [TODAY - dt.timedelta(days=int(d)) for d in rng.integers(0, 400, len(f))]
    f.insert(0, "finding_id", [f"VUL-{i:06d}" for i in range(len(f))])
    out["vulnerabilities"] = f.drop(columns=["cvss"])

    # --- Remediation backlog ---------------------------------------------------
    sample = f.sample(300, random_state=seed)
    out["remediation_backlog"] = pd.DataFrame(dict(
        work_item_id=[f"WI-{i:05d}" for i in range(len(sample))],
        cve_id=sample.cve_id.values, asset_ref=sample.asset_ref.values,
        estimated_effort_hours=rng.choice([1, 2, 4, 8], len(sample)),
        assigned_team=rng.choice(["IT Ops EU", "IT Ops NA", "IT Ops APAC", "OT Engineering"], len(sample)),
        status=rng.choice(["Open", "In progress", "Blocked"], len(sample), p=[0.6, 0.25, 0.15]),
    ))

    # --- Cybersecurity resources (48 specialists) -------------------------------
    staff = []
    for i in range(48):
        skill = rng.choice(["IT patching", "OT engineering", "Network", "Detection & response"],
                           p=[0.35, 0.15, 0.15, 0.35])
        staff.append(dict(staff_id=f"S{i:02d}", skill=skill,
                          remediation_hours_per_week=int(rng.choice([4, 6, 8, 10])),
                          day_rate_gbp=int(rng.choice([550, 650, 750, 900]))))
    out["staff"] = pd.DataFrame(staff)

    # --- Incident history (24 months) -------------------------------------------
    # Incidents disproportionately hit exploited, exposed weaknesses (that's the point)
    kev_cves = cves[cves.kev].cve_id.tolist()
    inc = []
    for i in range(24):
        c = rng.choice(kev_cves) if rng.random() < 0.7 else rng.choice(cves.cve_id)
        inc.append(dict(incident_id=f"INC-{i:03d}",
                        date=TODAY - dt.timedelta(days=int(rng.integers(30, 730))),
                        incident_type=rng.choice(["Ransomware attempt", "Initial access via exploit",
                                                  "OT disruption", "Data exfiltration"]),
                        exploited_cve=c, business_impact_gbp=int(rng.integers(50, 3000)) * 1000,
                        resolution_days=int(rng.integers(1, 40))))
    out["incidents"] = pd.DataFrame(inc)
    return out


def write(data: dict[str, pd.DataFrame], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, df in data.items():
        df.to_csv(out_dir / f"{name}.csv", index=False)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="data")
    p.add_argument("--seed", type=int, default=7)
    a = p.parse_args()
    d = generate(a.seed)
    write(d, Path(a.out))
    for k, v in d.items():
        print(f"{k:22s} {len(v):6d} rows")


if __name__ == "__main__":
    main()
