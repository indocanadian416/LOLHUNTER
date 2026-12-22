#!/usr/bin/env python3
"""Build LOLHUNTER's data files from the official Living-off-the-Land projects.

Output (all under data/):
  index.json          light records for list, filters and search
  detail/<src>.json   full records per source, loaded when an entry is opened
  status.json         per-source count, last good refresh and last error
  attack.json         ATT&CK technique -> name / tactics (from MITRE's STIX data)

Rules this script follows:
  * Nothing is invented. Fields a source does not provide stay blank.
  * ATT&CK IDs come only from source data; names and tactics from MITRE.
  * Queries are either links to source-provided detections, or filled-in
    templates from source fields (binary name, hash, domain, serial), labelled
    "generated, untested".
  * Attacker-style URLs, IPs and domains in examples are defanged.
  * If a source fails, its last good detail file is kept and the error logged.

Needs Python 3.9+ and PyYAML.
"""
import io
import json
import re
import sys
import tarfile
import traceback
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
DETAIL = DATA / "detail"
UA = {"User-Agent": "LOLHUNTER-data-refresh (+https://github.com/indocanadian416/LOLHUNTER)"}
NOW = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- helpers
def get(url, timeout=120):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def get_json(url):
    return json.loads(get(url))


def repo_files(repo, branch, prefix, suffixes=None):
    """Yield (path, text) for files under prefix in a GitHub repo tarball."""
    raw = get(f"https://codeload.github.com/{repo}/tar.gz/refs/heads/{branch}", timeout=300)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        for m in tar.getmembers():
            if not m.isfile():
                continue
            rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
            if not rel.startswith(prefix):
                continue
            if suffixes and not rel.endswith(tuple(suffixes)):
                continue
            yield rel, tar.extractfile(m).read().decode("utf-8", "replace")


def front_matter(text):
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) >= 3:
            return yaml.safe_load(parts[1]) or {}, parts[2]
    return yaml.safe_load(text) or {}, ""


def s(v):
    return "" if v is None else str(v).strip()


def listify(v):
    if v is None or v == "":
        return []
    return v if isinstance(v, list) else [v]


TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def techs(*vals):
    out = []
    for v in vals:
        for x in listify(v):
            out += TECH_RE.findall(str(x))
    return sorted(set(out))


def slug(x):
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", x.lower())).strip("-")


class _Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.out = []

    def handle_data(self, d):
        self.out.append(d)

    def handle_starttag(self, tag, attrs):
        if tag in ("p", "br", "li", "pre", "h2", "h3", "h4"):
            self.out.append("\n")


def html_text(h):
    p = _Text()
    p.feed(h or "")
    return re.sub(r"\n{3,}", "\n\n", "".join(p.out)).strip()


# Defanging: URLs, IPv4 and bare domains with common TLDs inside example text.
URL_RE = re.compile(r"\b(https?|ftp)://([^\s'\"<>`]+)", re.I)
IP_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
# lowercase only, so code such as System.Net.WebClient or System.IO is left alone
DOM_RE = re.compile(r"(?<![\w.])((?:[a-z0-9-]+\.)+)(com|net|org|io|ru|cn|info|xyz|top|biz|site|online|tk)\b(?!\.\w|\()")
SAFE_IPS = ("127.0.0.1", "0.0.0.0", "255.255.255.255")


def defang(t):
    if not t:
        return t

    def u(m):
        scheme = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}[m.group(1).lower()]
        return f"{scheme}://" + m.group(2).replace(".", "[.]", 2)

    t = URL_RE.sub(u, t)
    t = IP_RE.sub(lambda m: m.group(0) if m.group(0) in SAFE_IPS or m.group(0).startswith("10.") or m.group(0).startswith("192.168.")
                  else f"{m.group(1)}.{m.group(2)}.{m.group(3)}[.]{m.group(4)}", t)
    t = DOM_RE.sub(lambda m: m.group(1)[:-1] + "[.]" + m.group(2) if "[.]" not in m.group(0) else m.group(0), t)
    return t


def rx(name):
    return re.escape(name).replace("/", "\\/")


def kql_list(xs):
    return ", ".join(json.dumps(x) for x in xs)


# ---------------------------------------------------------------- query templates
GEN = "generated, untested"


def q(text, fp, label=GEN, note=""):
    return {"text": text, "label": label, "fp": fp, "note": note}


def process_queries(names, platform, fp):
    """Starter query: where has this binary run? Full hunts live in CyberDetect / THQV."""
    names = sorted({n for n in names if n})
    if not names:
        return {}
    plat = {"Windows": "Win", "Linux": "Lin", "macOS": "Mac"}[platform]
    flag = "i" if platform == "Windows" else ""
    op = "in~" if platform == "Windows" else "in"
    kql = ("DeviceProcessEvents\n| where Timestamp > ago(7d)\n"
           f"| where FileName {op} ({kql_list(names)})\n"
           "| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName")
    cql = (f"#event_simpleName=ProcessRollup2 event_platform={plat}\n"
           "| FileName=/^(" + "|".join(rx(n) for n in names) + f")$/{flag}\n"
           "| table([@timestamp, ComputerName, UserName, CommandLine, ParentBaseFileName])")
    return {"kql": q(kql, fp), "cql": q(cql, fp)}



# ---------------------------------------------------------------- link safety
# Only these destinations are ever shown as links. Anything else (personal repos,
# exploit PoCs, vendor download sites, file downloads) is dropped from the data.
SAFE_HOSTS = {
    "lolbas-project.github.io", "gtfobins.org", "www.loobins.io", "www.loldrivers.io", "lolrmm.io",
    "lolesxi-project.github.io", "lofl-project.github.io", "boostsecurityio.github.io", "web.archive.org",
    "attack.mitre.org", "learn.microsoft.com", "docs.microsoft.com", "nvd.nist.gov", "www.cve.org", "www.elastic.co",
}
SAFE_GITHUB_ORGS = {
    "sigmahq", "elastic", "splunk", "magicsword-io", "reverseclabs", "lolbas-project", "gtfobins", "infosecb",
    "lolesxi-project", "lofl-project", "boostsecurityio", "mitre-attack", "neo23x0", "redcanaryco", "microsoft", "azure",
}
BLOCK_PATH = re.compile(r"/(raw|releases/download|archive)/|\.(exe|zip|sys|dll|msi|7z|rar|ps1|bat|vbs|hta|js|jar|iso|img|dmg|pkg|apk|bin|gz|cab|scr|lnk|docm|xlsm)(?:[?#]|$)", re.I)


def safe_link(u):
    from urllib.parse import urlparse
    try:
        p = urlparse(u or "")
    except ValueError:
        return False
    host = (p.hostname or "").lower()
    if p.scheme != "https" or not host or BLOCK_PATH.search(p.path):
        return False
    if host == "web.archive.org":
        return p.path.rstrip("/").endswith("lots-project.com")
    if host == "github.com":
        parts = [x for x in p.path.split("/") if x]
        return bool(parts) and parts[0].lower() in SAFE_GITHUB_ORGS
    return host in SAFE_HOSTS


# ---------------------------------------------------------------- record builder
def rec(src, name, platform, category, description, mitre, abuse, url, updated="",
        detections=None, notes="", queries=None, extra=None, rid=None):
    r = {
        "id": rid or f"{src.lower()}:{slug(name)}",
        "name": name,
        "source": src,
        "platform": platform,
        "category": sorted({c for c in category if c}),
        "description": defang(description),
        "mitre": mitre,
        "abuse": [{"command": defang(a.get("command", "")), "description": defang(a.get("description", "")),
                   "context": a.get("context", "")} for a in abuse if a.get("command") or a.get("description")],
        "detection_notes": notes,
        "detections": [d for d in (detections or []) if safe_link(d.get("url"))],
        "queries": queries or {},
        "url": url,
        "updated": updated,
    }
    if not safe_link(url):
        raise ValueError(f"official URL not on the allow-list: {url}")
    if extra:
        extra = {k: v for k, v in extra.items() if k not in ("resources", "website")}  # never link out to these
        r["extra"] = extra
    return r


def det_links(items):
    """Source-provided detection links (Sigma, Elastic, Splunk, ...)."""
    out = []
    for d in listify(items):
        if isinstance(d, dict):
            for k, v in d.items():
                if isinstance(v, str) and v.startswith("http"):
                    out.append({"type": k, "url": v, "label": "source-provided"})
                elif k.lower() in ("name",) and d.get("url", "").startswith("http"):
                    out.append({"type": s(v), "url": d["url"], "label": "source-provided"})
                    break
    seen, uniq = set(), []
    for d in out:
        if d["url"] not in seen:
            seen.add(d["url"])
            uniq.append(d)
    return uniq


def norm_os(v):
    canon = {"windows": "Windows", "linux": "Linux", "macos": "macOS", "mac": "macOS", "osx": "macOS", "ios": "iOS", "android": "Android"}
    out = []
    parts = [p for x in listify(v) for p in re.split(r"[,;/]", s(x))]
    for x in parts:
        if not s(x):
            continue
        c = canon.get(s(x).lower().replace(" ", ""), s(x))
        if c and c not in out:
            out.append(c)
    order = ["Windows", "Linux", "macOS", "iOS", "Android"]
    return ", ".join(sorted(out, key=lambda o: order.index(o) if o in order else 99)) or "Windows"


# ---------------------------------------------------------------- sources
def src_lolbas():
    data = get_json("https://lolbas-project.github.io/api/lolbas.json")
    out = []
    for e in data:
        cmds = listify(e.get("Commands"))
        kind = (re.search(r"/lolbas/([^/]+)/", e.get("url", "")) or [None, ""])[1]
        fp = (f"{e['Name']} is a signed Windows component and runs legitimately; "
              "expect noise from admins, installers and management tools. Focus on unusual parents, user-writable paths and network arguments.")
        out.append(rec(
            "LOLBAS", s(e["Name"]), "Windows",
            [s(c.get("Category")) for c in cmds],
            s(e.get("Description")),
            techs(*[c.get("MitreID") for c in cmds]),
            [{"command": s(c.get("Command")), "description": s(c.get("Description")) + (f" Use case: {s(c.get('Usecase'))}." if c.get("Usecase") else ""),
              "context": ", ".join(x for x in [s(c.get("Category")), s(c.get("Privileges"))] if x)} for c in cmds],
            s(e.get("url")), s(e.get("Created")),
            detections=det_links(e.get("Detection")),
            queries=process_queries([s(e["Name"])], "Windows", fp),
            extra={"type": kind, "paths": [s(p.get("Path")) for p in listify(e.get("Full_Path")) if isinstance(p, dict)]},
        ))
    return out


def src_gtfobins():
    fns = yaml.safe_load(next(t for p, t in repo_files("GTFOBins/GTFOBins.github.io", "master", "_data/functions.yml")))
    out = []
    for path, text in repo_files("GTFOBins/GTFOBins.github.io", "master", "_gtfobins/"):
        name = path.split("/", 1)[1]
        if not name or name.startswith("."):
            continue
        fm, _ = front_matter(text)
        functions = fm.get("functions") or {}
        abuse, mitre, cats = [], [], []
        for fname, examples in functions.items():
            meta = fns.get(fname, {}) or {}
            label = meta.get("label", fname)
            cats.append(label)
            for ex in listify(examples):
                if not isinstance(ex, dict):
                    continue
                mitre += techs(ex.get("mitre") or meta.get("mitre"))
                ctx = ", ".join(sorted((ex.get("contexts") or {}).keys())) if isinstance(ex.get("contexts"), dict) else ""
                abuse.append({"command": s(ex.get("code")), "description": s(ex.get("comment")) or s(meta.get("description")),
                              "context": f"{label}" + (f" ({ctx})" if ctx else "")})
        fp = (f"{name} is a common Linux utility; most executions are legitimate. "
              "Look for it run via sudo or SUID, by web or service accounts, or with shell-spawning and network arguments.")
        out.append(rec("GTFOBins", name, "Linux", cats, s(fm.get("description")), sorted(set(mitre)), abuse,
                       f"https://gtfobins.org/gtfobins/{name}/", "",
                       queries=process_queries([name], "Linux", fp)))
    return out


def src_loobins():
    data = get_json("https://www.loobins.io/loobins.json")
    out = []
    for e in data:
        uses = listify(e.get("example_use_cases"))
        mitre, cats = [], []
        for u in uses:
            mitre += techs(u.get("techniques"))
            cats += [s(t) for t in listify(u.get("tactics"))]
        name = s(e.get("name"))
        fp = f"{name} ships with macOS and is used by admins and software. Baseline by parent process and user; flag unusual arguments."
        out.append(rec("LOOBins", name, "macOS", cats, s(e.get("full_description") or e.get("short_description")),
                       sorted(set(mitre)),
                       [{"command": s(u.get("code")), "description": s(u.get("description")), "context": s(u.get("name"))} for u in uses],
                       f"https://www.loobins.io/binaries/{name}/", s(e.get("created")),
                       detections=[d for d in det_links(e.get("detections")) if d["url"] != "N/A"],
                       queries=process_queries([name], "macOS", fp),
                       extra={"paths": listify(e.get("paths"))}))
    return out


def src_loldrivers():
    data = get_json("https://www.loldrivers.io/api/drivers.json")
    out = []
    for e in data:
        samples = [x for x in listify(e.get("KnownVulnerableSamples")) if isinstance(x, dict)]
        cmd = e.get("Commands") or {}
        cmd = cmd[0] if isinstance(cmd, list) and cmd else cmd
        tags = [s(t) for t in listify(e.get("Tags"))]
        name = tags[0] if tags else s(e.get("Id"))
        sha256 = sorted({s(x.get("SHA256")).lower() for x in samples if x.get("SHA256")})
        sha1 = sorted({s(x.get("SHA1")).lower() for x in samples if x.get("SHA1")})
        queries = {}
        if sha256 or sha1:
            fp = ("Exact hash matches against this list are high-fidelity. A vulnerable (not malicious) driver can still be "
                  "installed by legitimate vendor software: confirm who loaded it and why.")
            kq = ("DeviceEvents\n| where Timestamp > ago(30d) and ActionType == \"DriverLoad\"\n"
                  f"| where SHA256 in~ ({kql_list(sha256[:400])})" if sha256 else
                  "DeviceEvents\n| where Timestamp > ago(30d) and ActionType == \"DriverLoad\"\n"
                  f"| where SHA1 in~ ({kql_list(sha1[:400])})")
            kq += "\n| project Timestamp, DeviceName, FileName, FolderPath, SHA256"
            cq = ("#event_simpleName=DriverLoad\n"
                  f"| in(field=\"SHA256HashData\", values=[{', '.join(json.dumps(h) for h in sha256[:400])}], ignoreCase=true)\n"
                  "| table([@timestamp, ComputerName, ImageFileName, SHA256HashData])") if sha256 else ""
            queries["kql"] = q(kq, fp, note=f"{len(sha256)} SHA256 hashes from the source" + (" (first 400 used)" if len(sha256) > 400 else ""))
            if cq:
                queries["cql"] = q(cq, fp, note="")
        out.append(rec(
            "LOLDrivers", name, "Windows", [s(e.get("Category")).title()],
            s(cmd.get("Description")) if isinstance(cmd, dict) else "",
            techs(e.get("MitreID")),
            [{"command": s(cmd.get("Command")), "description": s(cmd.get("Usecase")),
              "context": ", ".join(x for x in [s(cmd.get("Privileges")), s(cmd.get("OperatingSystem"))] if x)}] if isinstance(cmd, dict) else [],
            f"https://www.loldrivers.io/drivers/{s(e.get('Id'))}/", s(e.get("Created")),
            detections=[{"type": "Microsoft vulnerable driver blocklist / LOLDrivers Sigma, YARA and Sysmon",
                         "url": "https://github.com/magicsword-io/LOLDrivers/tree/main/detections", "label": "source-provided"}],
            queries=queries,
            extra={"verified": s(e.get("Verified")), "tags": tags,
                   "samples": [{k: s(x.get(k)) for k in ("Filename", "OriginalFilename", "Company", "Product", "SHA256", "SHA1", "MD5") if x.get(k)} for x in samples[:60]],
                   "sample_count": len(samples)},
            rid=f"loldrivers:{s(e.get('Id'))}",
        ))
    return out


def src_lolrmm():
    data = get_json("https://lolrmm.io/api/rmm_tools.json")
    out = []
    for e in data:
        d = e.get("Details") or {}
        name = s(e.get("Name"))
        pe = d.get("PEMetadata") or {}
        pe = pe[0] if isinstance(pe, list) and pe else pe
        exe = sorted({Path(p.replace("\\", "/")).name for p in listify(d.get("InstallationPaths")) if s(p).lower().endswith(".exe")}
                     | {s(pe.get(k)) for k in ("Filename", "OriginalFileName") if isinstance(pe, dict) and s(pe.get(k)).lower().endswith(".exe")})
        doms = []
        for n in listify((e.get("Artifacts") or {}).get("Network")):
            doms += [s(x) for x in listify(n.get("Domains")) if s(x)]
        doms = sorted(set(doms))
        clean = sorted({x.lstrip("*.").strip() for x in doms if x.lstrip("*.").strip() and "*" not in x.lstrip("*.")})
        fp = (f"Sanctioned use of {name} in your environment will match. Keep an allow-list of approved RMM tools "
              "and hunt for unapproved tools, new installs and unusual hosts.")
        queries = {}
        if exe:
            queries = {
                "kql": q("DeviceProcessEvents\n| where Timestamp > ago(30d)\n"
                         f"| where FileName in~ ({kql_list(exe)})\n"
                         "| project Timestamp, DeviceName, AccountName, FileName, FolderPath", fp),
                "cql": q("#event_simpleName=ProcessRollup2 event_platform=Win\n"
                         f"| FileName=/^({'|'.join(rx(x) for x in exe)})$/i\n"
                         "| table([@timestamp, ComputerName, UserName, FileName, ImageFileName])", fp),
            }
        elif clean:
            queries = {
                "kql": q("DeviceNetworkEvents\n| where Timestamp > ago(30d)\n"
                         f"| where RemoteUrl has_any ({kql_list(clean[:50])})\n"
                         "| project Timestamp, DeviceName, RemoteUrl, InitiatingProcessFileName", fp),
                "cql": q("#event_simpleName=DnsRequest\n"
                         f"| DomainName=/({'|'.join(re.escape(x) for x in clean[:50])})$/i\n"
                         "| table([@timestamp, ComputerName, DomainName])", fp),
            }
        out.append(rec(
            "LOLRMM", name, norm_os(d.get("SupportedOS")), [s(e.get("Category"))] + [s(c) for c in listify(d.get("Capabilities"))],
            s(e.get("Description")), [],
            [],
            f"https://lolrmm.io/tools/{slug(name)}/", s(e.get("LastModified") or e.get("Created")),
            detections=[{"type": f"Sigma: {s(x.get('Description'))}", "url": s(x.get("Sigma")), "label": "source-provided"}
                        for x in listify(e.get("Detections")) if isinstance(x, dict) and s(x.get("Sigma")).startswith("http")],
            queries=queries,
            extra={"website": s(d.get("Website")), "domains": doms[:200], "executables": exe,
                   "installation_paths": [s(p) for p in listify(d.get("InstallationPaths"))][:40]},
        ))
    return out


def src_lolesxi():
    data = get_json("https://lolesxi-project.github.io/LOLESXi/api/lolesxi.json")
    out = []
    for e in data:
        cmds = listify(e.get("Commands"))
        name = s(e.get("Name"))
        abuse = []
        for c in cmds:
            abuse.append({"command": s(c.get("Command")), "description": s(c.get("Description")) + (f" Use case: {s(c.get('Usecase'))}" if c.get("Usecase") else ""),
                          "context": s(c.get("Category"))})
            for p in listify(c.get("ProceduralExamples"))[:6]:
                abuse.append({"command": s(p), "description": "Procedural example seen in the wild (from LOLESXi).", "context": s(c.get("Category"))})
        out.append(rec("LOLESXi", name, "ESXi", [s(c.get("Category")).title() for c in cmds], s(e.get("Description")),
                       techs(*[c.get("MitreID") for c in cmds]), abuse,
                       f"https://lolesxi-project.github.io/LOLESXi/lolesxi/Binaries/{name}/", s(e.get("Created")),
                       detections=det_links(e.get("Detection")),
                       notes="ESXi hosts usually run no EDR agent, so no Defender or CrowdStrike endpoint query is generated. "
                             "Hunt in ESXi shell and hostd logs forwarded to your SIEM (for example /var/log/shell.log)."))
    return out


def src_loflcab():
    out = []
    for path, text in repo_files("LOFL-Project/LOFLCAB", "main", "yml/", (".yml", ".yaml")):
        kind = path.split("/")[1]
        try:
            e = yaml.safe_load(text) or {}
        except yaml.YAMLError:
            continue
        name = s(e.get("Name"))
        if not name:
            continue
        cmds = listify(e.get("Commands"))
        page = Path(path).stem
        queries = {}
        fp = f"{name} is a legitimate admin tool; expect use by IT staff. Flag it on non-admin hosts, from unusual accounts or against many targets."
        if kind == "Binaries" and name.lower().endswith(".exe"):
            queries = process_queries([name], "Windows", fp)
        elif kind == "Cmdlets":
            queries = {
                "kql": q("DeviceProcessEvents\n| where Timestamp > ago(7d)\n"
                         f"| where FileName in~ (\"powershell.exe\", \"pwsh.exe\") and ProcessCommandLine has {json.dumps(name)}\n"
                         "| project Timestamp, DeviceName, AccountName, ProcessCommandLine", fp,
                         note="Finds the cmdlet typed on the command line; cmdlets inside script files need PowerShell logging."),
                "cql": q("#event_simpleName=ProcessRollup2 event_platform=Win\n| FileName=/^(powershell|pwsh)\\.exe$/i\n"
                         f"| CommandLine=/{rx(name)}/i\n| table([@timestamp, ComputerName, UserName, CommandLine])", fp,
                         note="Finds the cmdlet typed on the command line; cmdlets inside script files need PowerShell logging."),
            }
        out.append(rec("LOFLCAB", name, "Windows", [s(c.get("Function")) for c in cmds] + [kind[:-1] if kind.endswith("s") else kind],
                       s(e.get("Description")),
                       techs(*[c.get("MitreAttack") for c in cmds]),
                       [{"command": s(c.get("Command")), "description": s(c.get("Description")) + (" Use cases: " + "; ".join(s(u) for u in listify(c.get("Usecases"))) if c.get("Usecases") else ""),
                         "context": s(c.get("Function"))} for c in cmds],
                       f"https://lofl-project.github.io/loflcab/{kind}/{page}/", s(e.get("Updated")),
                       detections=det_links(e.get("Detections")), queries=queries,
                       extra={"type": kind, "toolsets": [s(t) for t in listify(e.get("Toolsets"))]},
                       rid=f"loflcab:{slug(kind)}-{slug(page)}"))
    return out


def src_lotp():
    data = get_json("https://boostsecurityio.github.io/lotp/api.json")
    out = []
    for e in data:
        name = s(e.get("name"))
        meta = e.get("meta") or {}
        out.append(rec("LOTP", name, "CI/CD", [s(t) for t in listify(e.get("tags"))], html_text(e.get("html")), [],
                       [], "https://boostsecurityio.github.io/lotp" + s(e.get("url")), "",
                       detections=[{"type": "Reference", "url": s(r), "label": "source-provided"} for r in listify(e.get("refs")) if s(r).startswith("http")],
                       notes="LOTP tools are abused through files a pipeline reads (config files, scripts). Review pull requests that change the "
                             "files listed below in workflows that run untrusted code; there is no endpoint query for this.",
                       extra={"files": listify(meta.get("files")), "sinks": listify(meta.get("sinks"))}))
    return out


def src_lolcerts():
    import csv
    out = []
    for kind in ("leaked", "malicious"):
        text = get(f"https://raw.githubusercontent.com/ReversecLabs/lolcerts/main/csv/{kind}.csv").decode("utf-8", "replace")
        for row in csv.DictReader(io.StringIO(text)):
            name = s(row.get("name"))
            serial = s(row.get("serial"))
            queries = {}
            if serial:
                hexs = serial.replace(":", "").lower()
                queries["kql"] = q("DeviceFileCertificateInfo\n| where Timestamp > ago(30d)\n"
                                   f"| where tolower(replace_string(CertificateSerialNumber, \":\", \"\")) == {json.dumps(hexs)}\n"
                                   "| project Timestamp, DeviceName, SHA1, Signer, Issuer",
                                   "A leaked certificate also signed the vendor's genuine software, so legitimate files can match. "
                                   "Check signing time against the leak date and the file's origin.")
            out.append(rec("LOLCerts", name.replace("_", " ").title(), "Windows", [kind.title(), s(row.get("status")).title()],
                           s(row.get("description")), [], [],
                           f"https://github.com/ReversecLabs/lolcerts/blob/main/{kind}/{name}.yml", s(row.get("date")),
                           detections=[{"type": "Reference", "url": s(r), "label": "source-provided"} for r in s(row.get("references")).split() if r.startswith("http")]
                           + [{"type": "YARA rules", "url": "https://github.com/ReversecLabs/lolcerts/tree/main/yara", "label": "source-provided"}],
                           queries=queries,
                           notes="No CrowdStrike query: certificate serial fields in Falcon events are not verified here.",
                           extra={"issuer": s(row.get("issuer")), "serial": serial, "status": s(row.get("status"))}))
    return out


def src_lots_curated():
    """The 19 LOTS entries originally written for LOLHUNTER (lots-project.com is offline)."""
    items = json.loads((DATA / "curated_lots.json").read_text())
    fixes = {
        # The original Discord query matched a domain against an IP field; corrected to a DNS lookup.
        "Discord": "#event_simpleName=DnsRequest DomainName=/(?:cdn\\.discordapp\\.com|discord\\.com)$/i\n"
                   "| join(query={#event_simpleName=ProcessRollup2 FileName!=/^discord\\.exe$/i}, field=[ContextProcessId], key=[TargetProcessId], include=[FileName, CommandLine])\n"
                   "| table([@timestamp, ComputerName, DomainName, FileName, CommandLine])",
    }
    out = []
    for e in items:
        name = e["name"]
        m = re.search(r"Domains:\s*([^.]*(?:\.[a-z][^.\s]*)*?)\.\s", e["desc"])
        doms = re.findall(r"[a-z0-9.-]+\.[a-z]{2,}(?:/[a-z/]+)?", e["desc"].split(". ")[0].replace("Domains:", ""))
        fp = (f"{name} is a widely used legitimate service; browser and the official app traffic will match. "
              "Focus on scripting engines, LOLBins and unsigned processes talking to it.")
        hosts = sorted({d.split("/")[0] for d in doms})
        queries = {}
        if hosts:
            queries = {
                "kql": q("DeviceNetworkEvents\n| where Timestamp > ago(7d)\n"
                         f"| where RemoteUrl has_any ({kql_list(hosts)})\n"
                         "| project Timestamp, DeviceName, RemoteUrl, InitiatingProcessFileName", fp),
                "cql": q("#event_simpleName=DnsRequest\n"
                         f"| DomainName=/({'|'.join(re.escape(h) for h in hosts)})$/i\n"
                         "| table([@timestamp, ComputerName, DomainName])", fp,
                         note="Starter version of the query from the original LOLHUNTER page."),
            }
        else:
            queries = {"cql": q(fixes.get(name, e["payload"]), fp, note="Written for the original LOLHUNTER page.")}
        out.append(rec("LOTS (curated)", name, "Cloud / SaaS", e.get("function", []), e["desc"], [], [],
                       "https://web.archive.org/web/2026/https://lots-project.com/", "",
                       notes="Curated by LOLHUNTER from the LOTS Project (lots-project.com, now offline; archived copy linked).",
                       queries=queries, rid=f"lots:{slug(name)}"))
    return out


SOURCES = {
    "LOLBAS": (src_lolbas, "lolbas"),
    "GTFOBins": (src_gtfobins, "gtfobins"),
    "LOOBins": (src_loobins, "loobins"),
    "LOLDrivers": (src_loldrivers, "loldrivers"),
    "LOLRMM": (src_lolrmm, "lolrmm"),
    "LOLESXi": (src_lolesxi, "lolesxi"),
    "LOFLCAB": (src_loflcab, "loflcab"),
    "LOTP": (src_lotp, "lotp"),
    "LOLCerts": (src_lolcerts, "lolcerts"),
    "LOTS (curated)": (src_lots_curated, "lots"),
}


# ---------------------------------------------------------------- ATT&CK
def build_attack():
    path = DATA / "attack.json"
    try:
        stix = get_json("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json")
        out = {}
        for o in stix["objects"]:
            if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
            if ext:
                out[ext["external_id"]] = {"n": o["name"], "t": sorted({p["phase_name"].replace("-", " ").title()
                                                                      for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"})}
        path.write_text(json.dumps(out, separators=(",", ":"), sort_keys=True))
        return out, None
    except Exception as ex:  # keep last good
        print(f"ATT&CK refresh failed: {ex}", file=sys.stderr)
        return (json.loads(path.read_text()) if path.exists() else {}), str(ex)


# ---------------------------------------------------------------- main
def main():
    DETAIL.mkdir(parents=True, exist_ok=True)
    status_path = DATA / "status.json"
    status = json.loads(status_path.read_text()) if status_path.exists() else {"sources": {}}
    attack, attack_err = build_attack()
    status["attack"] = {"refreshed": NOW if not attack_err else status.get("attack", {}).get("refreshed", ""), "error": attack_err or ""}

    only = set(sys.argv[1:])
    for label, (fn, key) in SOURCES.items():
        if only and key not in only:
            continue
        st = status["sources"].setdefault(label, {})
        try:
            recs = fn()
            if not recs:
                raise RuntimeError("source returned no entries")
            ids, uniq = set(), []
            for r in recs:
                base, n = r["id"], 2
                while r["id"] in ids:
                    r["id"] = f"{base}-{n}"
                    n += 1
                ids.add(r["id"])
                uniq.append(r)
            (DETAIL / f"{key}.json").write_text(json.dumps({x["id"]: x for x in uniq}, ensure_ascii=False, separators=(",", ":")))
            st.update({"count": len(uniq), "refreshed": NOW, "error": "", "file": f"detail/{key}.json"})
            print(f"{label:16} {len(uniq):5} entries")
        except Exception as ex:
            st.update({"error": f"{NOW}: {type(ex).__name__}: {ex}", "file": f"detail/{key}.json"})
            print(f"{label:16} FAILED, keeping last good data: {ex}", file=sys.stderr)
            traceback.print_exc()

    # Rebuild the light index from whatever detail files exist (fresh or last good).
    index = []
    for label, (_, key) in SOURCES.items():
        f = DETAIL / f"{key}.json"
        if not f.exists():
            continue
        for r in json.loads(f.read_text()).values():
            tac = sorted({t for m in r["mitre"] for t in attack.get(m, attack.get(m.split(".")[0], {})).get("t", [])})
            hay = " ".join([r["name"], r["description"], " ".join(r["category"]), " ".join(r["mitre"]), " ".join(tac), r["platform"],
                            " ".join(a["command"] + " " + a["description"] for a in r["abuse"]),
                            " ".join(r.get("extra", {}).get("tags", [])), " ".join(r.get("extra", {}).get("domains", [])),
                            " ".join(r.get("extra", {}).get("executables", []))])
            index.append({
                "id": r["id"], "n": r["name"], "s": r["source"], "f": key, "p": r["platform"], "c": r["category"][:8],
                "d": r["description"][:220], "m": r["mitre"], "t": tac, "u": r["updated"],
                "q": [k for k in ("kql", "cql") if r["queries"].get(k)],
                "x": re.sub(r"\s+", " ", hay.lower())[:1500],
            })
    index.sort(key=lambda r: (r["s"], r["n"].lower()))
    (DATA / "index.json").write_text(json.dumps(index, ensure_ascii=False, separators=(",", ":")))
    status["generated"] = NOW
    status["total"] = len(index)
    status_path.write_text(json.dumps(status, indent=1, ensure_ascii=False))
    print(f"index: {len(index)} entries")
    failed = [k for k, v in status["sources"].items() if v.get("error")]
    if failed:
        print("failed sources (last good data kept): " + ", ".join(failed), file=sys.stderr)


if __name__ == "__main__":
    main()
