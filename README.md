# LOLHUNTER

**Live:** https://indocanadian416.github.io/LOLHUNTER/

One searchable portal for the community's Living-off-the-Land projects, for threat hunters and detection engineers:
Windows (LOLBAS), Linux (GTFOBins), macOS (LOOBins), vulnerable and malicious drivers (LOLDrivers), remote access tools (LOLRMM),
VMware ESXi (LOLESXi), foreign-land admin cmdlets and binaries (LOFLCAB), CI/CD pipeline tools (LOTP),
abused code-signing certificates (LOLCerts) and curated trusted-site (LOTS) entries.

- Filter by source, platform, ATT&CK tactic and category; search across every field; paste a driver hash to look it up.
- Each entry shows the source's abuse examples (defanged), ATT&CK mapping, source-provided detections, and
  short Microsoft Defender (KQL) / CrowdStrike (CQL) starter queries to find first hits, labelled **generated, untested**.
  Full hunts live in [CyberDetect](https://indocanadian416.github.io/CyberDetect/) and [THQV](https://indocanadian416.github.io/THQV/).
- Shareable links for searches and entries; export filtered results to CSV or JSON.

A listed binary, driver or tool is not malicious by itself: context decides.

## Data

`scripts/build_data.py` converts every source into one schema (name, source, platform, category, description,
ATT&CK IDs, abuse examples, detection notes, hunting queries, official URL, last updated) and writes `data/`.
Missing fields stay blank: nothing is invented. A GitHub Action (`.github/workflows/refresh-data.yml`) refreshes
the data every Monday; if a source fails, its last good data is kept and the error is logged in `data/status.json`.

```bash
pip install pyyaml
python scripts/build_data.py            # all sources
python scripts/build_data.py lolrmm     # one source
```

## License and credits

GPL-3.0. Imported data keeps its original license; see [NOTICE.md](NOTICE.md) for every project credited.
