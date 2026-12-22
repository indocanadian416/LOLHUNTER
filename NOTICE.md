# NOTICE

LOLHUNTER is released under the GNU General Public License v3.0 (see `LICENSE`).

LOLHUNTER republishes data converted from the community projects below. Each keeps its
original license and copyright; all credit for the research belongs to those projects and
their contributors. Fixes and new entries should go upstream to the original project.

| Project | Repository | License | Used for |
|---|---|---|---|
| LOLBAS | https://github.com/LOLBAS-Project/LOLBAS | GPL-3.0 | Windows binaries, scripts, libraries (`data/detail/lolbas.json`) |
| GTFOBins | https://github.com/GTFOBins/GTFOBins.github.io | GPL-3.0 | Unix binaries (`data/detail/gtfobins.json`) |
| LOOBins | https://github.com/infosecB/LOOBins | GPL-3.0 | macOS binaries (`data/detail/loobins.json`) |
| LOLESXi | https://github.com/LOLESXi-Project/LOLESXi | GPL-3.0 | ESXi commands (`data/detail/lolesxi.json`) |
| LOFLCAB | https://github.com/LOFL-Project/LOFLCAB | GPL-3.0 | Living-off-the-foreign-land cmdlets and binaries (`data/detail/loflcab.json`) |
| LOLDrivers | https://github.com/magicsword-io/LOLDrivers | Apache-2.0 | Vulnerable and malicious drivers (`data/detail/loldrivers.json`) |
| LOLRMM | https://github.com/magicsword-io/LOLRMM | Apache-2.0 | Remote monitoring and management tools (`data/detail/lolrmm.json`) |
| LOTP | https://github.com/boostsecurityio/lotp | Apache-2.0 | CI/CD pipeline tools (`data/detail/lotp.json`) |
| LOLCerts | https://github.com/ReversecLabs/lolcerts | Apache-2.0 | Leaked and malicious code-signing certificates (`data/detail/lolcerts.json`) |
| MITRE ATT&CK® | https://github.com/mitre-attack/attack-stix-data | ATT&CK Terms of Use | Technique names and tactics (`data/attack.json`) |

Changes made to imported data: fields are mapped to one schema, Markdown/HTML is reduced to
plain text, URLs/IPs/domains in examples are defanged, LOLDrivers samples are limited to 60
per driver, reference links are kept only for an allow-list of project, vendor-documentation and
detection-rule sites (no personal repositories, exploit code or file downloads), and hunting queries marked "generated, untested" are produced by LOLHUNTER from
the source fields. Apache-2.0 sources are provided "AS IS", without warranties or conditions.

Linked but not imported (no license that permits redistribution, or offline):
LOLC2 (not linked: it catalogs command-and-control frameworks), LOLAD (https://lolad-project.github.io/),
LOTS Project (lots-project.com, offline; archived copy on the Internet Archive).
The 19 LOTS entries in `data/curated_lots.json` were written for LOLHUNTER.

MITRE ATT&CK® is a registered trademark of The MITRE Corporation.
