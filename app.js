/* LOLHUNTER: reads data/index.json (built by scripts/build_data.py) and loads
   data/detail/<source>.json only when an entry is opened or exported.
   Every imported value is escaped before it touches the DOM. */
(() => {
  "use strict";

  const PAGE = 60;
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  // Links built from imported data are shown only for these destinations (mirrors scripts/build_data.py).
  const SAFE_HOSTS = new Set(["lolbas-project.github.io", "gtfobins.org", "www.loobins.io", "www.loldrivers.io", "lolrmm.io", "lolesxi-project.github.io",
    "lofl-project.github.io", "boostsecurityio.github.io", "attack.mitre.org", "learn.microsoft.com", "docs.microsoft.com", "nvd.nist.gov", "www.cve.org", "www.elastic.co"]);
  const SAFE_ORGS = new Set(["sigmahq", "elastic", "splunk", "magicsword-io", "reverseclabs", "lolbas-project", "gtfobins", "infosecb", "lolesxi-project",
    "lofl-project", "boostsecurityio", "mitre-attack", "neo23x0", "redcanaryco", "microsoft", "azure"]);
  const safeUrl = (u) => {
    let p; try { p = new URL(u); } catch { return ""; }
    if (p.protocol !== "https:" || /\/(raw|releases\/download|archive)\/|\.(exe|zip|sys|dll|msi|7z|rar|ps1|bat|vbs|hta|js|jar|iso|img|dmg|pkg|apk|bin|gz|cab|scr|lnk)$/i.test(p.pathname)) return "";
    const h = p.hostname.toLowerCase();
    if (h === "web.archive.org") return /lots-project\.com\/?$/.test(p.pathname) ? u : "";
    if (h === "github.com") return SAFE_ORGS.has((p.pathname.split("/")[1] || "").toLowerCase()) ? u : "";
    return SAFE_HOSTS.has(h) ? u : "";
  };

  // Source styling + credits (license verified against each repository)
  const SRC = {
    "LOLBAS":         { icon: "fab fa-windows",      cls: "border-blue-500/30 text-blue-400 bg-blue-500/10",       covers: "Windows binaries, scripts and libraries", repo: "https://github.com/LOLBAS-Project/LOLBAS", site: "https://lolbas-project.github.io/", license: "GPL-3.0" },
    "GTFOBins":       { icon: "fab fa-linux",        cls: "border-emerald-500/30 text-emerald-400 bg-emerald-500/10", covers: "Unix binaries (shells, SUID, sudo)", repo: "https://github.com/GTFOBins/GTFOBins.github.io", site: "https://gtfobins.org/", license: "GPL-3.0" },
    "LOOBins":        { icon: "fab fa-apple",        cls: "border-zinc-400/30 text-zinc-200 bg-zinc-400/10",       covers: "macOS built-in binaries", repo: "https://github.com/infosecB/LOOBins", site: "https://www.loobins.io/", license: "GPL-3.0" },
    "LOLDrivers":     { icon: "fas fa-microchip",    cls: "border-red-500/30 text-red-400 bg-red-500/10",          covers: "Vulnerable and malicious Windows drivers", repo: "https://github.com/magicsword-io/LOLDrivers", site: "https://www.loldrivers.io/", license: "Apache-2.0" },
    "LOLRMM":         { icon: "fas fa-desktop",      cls: "border-orange-500/30 text-orange-400 bg-orange-500/10", covers: "Remote monitoring and management tools", repo: "https://github.com/magicsword-io/LOLRMM", site: "https://lolrmm.io/", license: "Apache-2.0" },
    "LOLESXi":        { icon: "fas fa-server",       cls: "border-teal-500/30 text-teal-400 bg-teal-500/10",       covers: "VMware ESXi commands used by ransomware", repo: "https://github.com/LOLESXi-Project/LOLESXi", site: "https://lolesxi-project.github.io/LOLESXi/", license: "GPL-3.0" },
    "LOFLCAB":        { icon: "fas fa-network-wired", cls: "border-indigo-500/30 text-indigo-400 bg-indigo-500/10", covers: "Admin cmdlets and binaries run against remote hosts", repo: "https://github.com/LOFL-Project/LOFLCAB", site: "https://lofl-project.github.io/", license: "GPL-3.0" },
    "LOTP":           { icon: "fas fa-code-branch",  cls: "border-yellow-500/30 text-yellow-300 bg-yellow-500/10", covers: "CI/CD pipeline tools that run code from files", repo: "https://github.com/boostsecurityio/lotp", site: "https://boostsecurityio.github.io/lotp/", license: "Apache-2.0" },
    "LOLCerts":       { icon: "fas fa-certificate",  cls: "border-pink-500/30 text-pink-400 bg-pink-500/10",       covers: "Leaked or abused code-signing certificates", repo: "https://github.com/ReversecLabs/lolcerts", site: "https://github.com/ReversecLabs/lolcerts", license: "Apache-2.0" },
    "LOTS (curated)": { icon: "fas fa-cloud",        cls: "border-purple-500/30 text-purple-400 bg-purple-500/10", covers: "Trusted sites abused for staging, C2 and exfiltration (curated by LOLHUNTER)", repo: "https://web.archive.org/web/2026/https://lots-project.com/", site: "https://web.archive.org/web/2026/https://lots-project.com/", license: "LOLHUNTER entries" },
  };
  const srcTag = (s) => `<span class="tag border ${SRC[s]?.cls || "border-zinc-600 text-zinc-300"}"><i class="${SRC[s]?.icon || "fas fa-cube"} mr-1" aria-hidden="true"></i>${esc(s)}</span>`;

  const state = { all: [], view: [], shown: PAGE, q: "", src: new Set(), plat: "", tac: "", cat: "", sort: "name", onlyQ: false, attack: {}, status: {}, detail: {}, hashHits: null };

  /* ---------------------------------------------------------------- load */
  async function load() {
    $("#resultsGrid").innerHTML = Array.from({ length: 8 }, () => '<div class="glass rounded-2xl h-48 animate-pulse" aria-hidden="true"></div>').join("");
    try {
      const [idx, status, attack] = await Promise.all(["data/index.json", "data/status.json", "data/attack.json"].map((u) => fetch(u, { cache: "no-cache" }).then((r) => { if (!r.ok) throw new Error(u + " " + r.status); return r.json(); })));
      state.all = idx;
      state.status = status;
      state.attack = attack;
      init();
    } catch (e) {
      $("#resultsGrid").innerHTML = `<div class="col-span-full text-center py-12 text-zinc-400">The data could not be loaded (${esc(e.message)}). Try again in a moment, or browse the <a class="underline" href="https://github.com/indocanadian416/LOLHUNTER/tree/main/data">data in the repository</a>.</div>`;
    }
  }

  function detailFile(file) {
    if (!state.detail[file]) state.detail[file] = fetch(`data/detail/${file}.json`).then((r) => { if (!r.ok) throw new Error(r.status); return r.json(); });
    return state.detail[file];
  }

  /* ---------------------------------------------------------------- init */
  function init() {
    const all = state.all;
    const sources = Object.keys(SRC).filter((s) => all.some((r) => r.s === s));
    const tech = new Set(all.flatMap((r) => r.m));
    const withQ = all.filter((r) => r.q.length).length;
    const st = state.status;
    const refreshed = Object.values(st.sources || {}).map((x) => x.refreshed).filter(Boolean).sort().pop() || st.generated;
    $("#heroStatus").textContent = `${all.length.toLocaleString()} entries from ${sources.length} sources · refreshed ${fmtDate(refreshed)}`;

    $("#stats").innerHTML = [
      ["Entries", all.length], ["Sources", sources.length], ["ATT&CK techniques", tech.size], ["Entries with queries", withQ],
    ].map(([l, v]) => `<div class="glass rounded-2xl p-4 sm:p-5"><dt class="text-xs font-semibold text-zinc-500 uppercase tracking-wider">${esc(l)}</dt><dd class="text-2xl sm:text-3xl font-black mt-1 code-font">${v.toLocaleString()}</dd></div>`).join("");

    $("#sourceTiles").innerHTML = sources.map((s) => {
      const n = all.filter((r) => r.s === s).length;
      const info = st.sources?.[s] || {};
      return `<button class="glass rounded-2xl p-4 text-left card-hover" data-tile="${esc(s)}" aria-label="Filter to ${esc(s)}: ${n} entries">
        <div class="flex items-center justify-between gap-2"><span class="font-bold text-white text-sm"><i class="${SRC[s].icon} mr-1.5 ${SRC[s].cls.split(" ").find((c) => c.startsWith("text-"))}" aria-hidden="true"></i>${esc(s)}</span>${info.error ? '<i class="fas fa-triangle-exclamation text-amber-400" title="Last refresh failed; showing last good data" aria-label="Last refresh failed"></i>' : ""}</div>
        <div class="text-2xl font-black code-font mt-2">${n.toLocaleString()}</div>
        <div class="text-xs text-zinc-500 mt-1">${info.refreshed ? "Refreshed " + esc(fmtDate(info.refreshed)) : ""}</div></button>`;
    }).join("");

    $("#sourceFilters").innerHTML = `<button class="filter-btn px-5 py-2.5 rounded-full glass text-sm font-semibold transition hover:bg-zinc-800" data-src="" aria-pressed="true">All sources</button>` +
      sources.map((s) => `<button class="filter-btn px-4 py-2.5 rounded-full glass text-sm font-semibold transition hover:bg-zinc-800 ${SRC[s].cls.split(" ").find((c) => c.startsWith("text-"))}" data-src="${esc(s)}" aria-pressed="false"><i class="${SRC[s].icon} mr-1" aria-hidden="true"></i>${esc(s)}</button>`).join("");

    const plats = new Set(all.flatMap((r) => r.p.split(", ")));
    fill("#fPlatform", [...plats].sort((a, b) => count(all, (r) => r.p.split(", ").includes(b)) - count(all, (r) => r.p.split(", ").includes(a))), (p) => count(all, (r) => r.p.split(", ").includes(p)));
    const tacOrder = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Stealth", "Defense Evasion", "Defense Impairment", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command And Control", "Exfiltration", "Impact"];
    const tacs = [...new Set(all.flatMap((r) => r.t))].sort((a, b) => (tacOrder.indexOf(a) + 1 || 99) - (tacOrder.indexOf(b) + 1 || 99));
    fill("#fTactic", tacs, (t) => count(all, (r) => r.t.includes(t)));
    const cats = tally(all.flatMap((r) => r.c)).filter(([, n]) => n >= 3).slice(0, 120).map(([c]) => c);
    fill("#fCategory", cats.sort((a, b) => a.localeCompare(b)), (c) => count(all, (r) => r.c.includes(c)));

    $("#creditRows").innerHTML = sources.map((s) => {
      const info = st.sources?.[s] || {};
      return `<tr class="border-b border-zinc-800/60 last:border-0">
        <td class="p-3 font-semibold whitespace-nowrap"><a class="hover:text-cyan-300 underline decoration-zinc-700" href="${esc(SRC[s].site)}" target="_blank" rel="noopener">${esc(s)}</a> <a class="text-zinc-500 hover:text-zinc-300 ml-1" href="${esc(SRC[s].repo)}" target="_blank" rel="noopener" aria-label="${esc(s)} repository"><i class="fab fa-github" aria-hidden="true"></i></a></td>
        <td class="p-3 text-zinc-400">${esc(SRC[s].covers)}</td>
        <td class="p-3 code-font text-zinc-300 whitespace-nowrap">${esc(SRC[s].license)}</td>
        <td class="p-3 code-font">${count(all, (r) => r.s === s).toLocaleString()}</td>
        <td class="p-3 text-zinc-400 whitespace-nowrap">${esc(fmtDate(info.refreshed))}${info.error ? ` <span class="text-amber-400" title="${esc(info.error)}">· last refresh failed</span>` : ""}</td></tr>`;
    }).join("");

    readUrl();
    bind();
    apply(false);
    const entry = new URLSearchParams(location.search).get("entry");
    if (entry) openEntry(entry, null, false);
  }

  const count = (arr, fn) => arr.reduce((n, x) => n + (fn(x) ? 1 : 0), 0);
  const tally = (arr) => Object.entries(arr.reduce((m, v) => ((m[v] = (m[v] || 0) + 1), m), {})).sort((a, b) => b[1] - a[1]);
  function fill(sel, values, n) { $(sel).insertAdjacentHTML("beforeend", values.map((v) => `<option value="${esc(v)}">${esc(v)} (${n(v)})</option>`).join("")); }
  function fmtDate(iso) {
    if (!iso) return "";
    const d = new Date(/^\d{4}-\d{2}-\d{2}$/.test(iso) ? iso + "T00:00:00Z" : iso);
    return isNaN(d) ? iso : d.toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
  }

  /* ---------------------------------------------------------------- filter */
  const HASH_RE = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i;

  async function apply(push = true) {
    const q = state.q.trim().toLowerCase();
    state.hashHits = null;
    if (HASH_RE.test(q)) {
      // Driver hash lookup: search every sample hash in LOLDrivers
      try {
        const d = await detailFile("loldrivers");
        state.hashHits = new Set(Object.values(d).filter((r) => (r.extra?.samples || []).some((x) => [x.SHA256, x.SHA1, x.MD5].some((h) => (h || "").toLowerCase() === q))).map((r) => r.id));
      } catch { state.hashHits = new Set(); }
    }
    const terms = q.split(/\s+/).filter(Boolean);
    let v = state.all.filter((r) =>
      (state.hashHits ? state.hashHits.has(r.id) : terms.every((t) => r.x.includes(t) || r.id.includes(t))) &&
      (!state.src.size || state.src.has(r.s)) &&
      (!state.plat || r.p.split(", ").includes(state.plat)) &&
      (!state.tac || r.t.includes(state.tac)) &&
      (!state.cat || r.c.includes(state.cat)) &&
      (!state.onlyQ || r.q.length));
    if (terms.length && !state.hashHits) {
      // rank exact and prefix name matches first
      const score = (r) => { const n = r.n.toLowerCase(); return n === q ? 0 : n.startsWith(q) ? 1 : n.includes(q) ? 2 : 3; };
      v.sort((a, b) => score(a) - score(b) || a.n.localeCompare(b.n));
    } else if (state.sort === "updated") v.sort((a, b) => (b.u || "").localeCompare(a.u || "") || a.n.localeCompare(b.n));
    else if (state.sort === "source") v.sort((a, b) => a.s.localeCompare(b.s) || a.n.localeCompare(b.n));
    else v.sort((a, b) => a.n.localeCompare(b.n, undefined, { sensitivity: "base" }));
    state.view = v;
    render();
    if (push) writeUrl();
    $("#resetBtn").hidden = !(state.q || state.src.size || state.plat || state.tac || state.cat || state.onlyQ);
  }

  function card(r) {
    const desc = r.d || (r.c.length ? `${r.s} functions: ${r.c.join(", ")}` : "");
    const tac = r.t.slice(0, 3).map((t) => `<span class="text-[10px] bg-zinc-800/80 border border-zinc-700/50 px-2 py-1 rounded text-zinc-300 font-mono uppercase tracking-tight">${esc(t)}</span>`).join("") +
      (r.t.length > 3 ? `<span class="text-[10px] bg-zinc-800/80 border border-zinc-700/50 px-2 py-1 rounded text-zinc-500 font-mono">+${r.t.length - 3}</span>` : "");
    const cats = !r.t.length ? r.c.slice(0, 3).map((c) => `<span class="text-[10px] bg-zinc-800/80 border border-zinc-700/50 px-2 py-1 rounded text-zinc-400 font-mono uppercase tracking-tight">${esc(c)}</span>`).join("") : "";
    const qs = r.q.map((k) => `<span class="text-[10px] code-font px-1.5 py-0.5 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/20">${k.toUpperCase()}</span>`).join("");
    return `<article class="glass p-5 rounded-2xl card-hover h-full flex flex-col relative">
      <div class="flex justify-between items-start gap-3 mb-2">
        <h3 class="text-lg font-bold text-white tracking-tight break-all"><a href="?entry=${encodeURIComponent(r.id)}" data-entry="${esc(r.id)}" class="after:absolute after:inset-0 focus:outline-none">${esc(r.n)}</a></h3>
        ${srcTag(r.s)}
      </div>
      <p class="text-xs text-zinc-500 mb-2">${esc(r.p)}${r.m.length ? ` · ${r.m.length} ATT&amp;CK` : ""}</p>
      <p class="text-sm text-zinc-400 mb-4 flex-grow line-clamp-3">${esc(desc)}</p>
      <div class="flex flex-wrap items-center gap-1.5 mt-auto">${tac}${cats}<span class="flex-1"></span>${qs}</div>
    </article>`;
  }

  function render() {
    const n = state.view.length;
    const list = state.view.slice(0, state.shown);
    $("#resultCount").textContent = state.hashHits ? `${n} driver${n === 1 ? "" : "s"} match this hash` : n === state.all.length ? `${n.toLocaleString()} entries` : `${n.toLocaleString()} of ${state.all.length.toLocaleString()} entries`;
    $("#resultsGrid").innerHTML = n ? list.map(card).join("") :
      `<div class="col-span-full text-center py-14 text-zinc-400"><i class="fas fa-ghost text-4xl mb-4 text-zinc-600" aria-hidden="true"></i>
        <p class="text-zinc-200 font-semibold">${state.hashHits ? "No LOLDrivers sample has this hash." : "Nothing matches these filters."}</p>
        <p class="text-sm mt-1">Try a binary name (rundll32), a technique (T1105), a tool (AnyDesk) or remove a filter.</p>
        <button class="mt-4 px-4 py-2 rounded-full glass text-sm font-semibold" data-reset>Clear search and filters</button></div>`;
    const hint = $("#searchHint");
    if (state.q.trim()) {
      hint.innerHTML = n ? `<b class="text-white">${n.toLocaleString()}</b> ${state.hashHits ? "driver" + (n === 1 ? "" : "s") : "match" + (n === 1 ? "" : "es")} · <button type="button" data-go class="text-cyan-300 underline underline-offset-2">show results <i class="fas fa-arrow-down text-xs" aria-hidden="true"></i></button>`
        : `No matches for <b class="text-white">${esc(state.q.trim())}</b>. Try a shorter word, a technique ID or a tool name.`;
    } else hint.textContent = "";
    $("#moreBtn").hidden = state.shown >= n;
    $("#moreBtn").textContent = `Show more (${(n - Math.min(n, state.shown)).toLocaleString()} left)`;
  }

  function goResults() {
    $("#library").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
  }

  /* ---------------------------------------------------------------- URL */
  function readUrl() {
    const p = new URLSearchParams(location.search);
    state.q = p.get("q") || "";
    (p.get("src") || "").split(",").filter((s) => SRC[s]).forEach((s) => state.src.add(s));
    state.plat = p.get("platform") || "";
    state.tac = p.get("tactic") || "";
    state.cat = p.get("category") || "";
    state.sort = p.get("sort") || "name";
    state.onlyQ = p.get("queries") === "1";
    $("#searchInput").value = state.q;
    $("#fPlatform").value = state.plat; $("#fTactic").value = state.tac; $("#fCategory").value = state.cat; $("#fSort").value = state.sort;
    $("#fQueries").checked = state.onlyQ;
    syncSrc();
  }
  function urlFor(entry) {
    const p = new URLSearchParams();
    if (state.q) p.set("q", state.q);
    if (state.src.size) p.set("src", [...state.src].join(","));
    if (state.plat) p.set("platform", state.plat);
    if (state.tac) p.set("tactic", state.tac);
    if (state.cat) p.set("category", state.cat);
    if (state.sort !== "name") p.set("sort", state.sort);
    if (state.onlyQ) p.set("queries", "1");
    if (entry) p.set("entry", entry);
    const qs = p.toString();
    return location.pathname + (qs ? "?" + qs : "");
  }
  function writeUrl(entry = currentEntry) { history.replaceState(null, "", urlFor(entry)); }
  function syncSrc() {
    $$("[data-src]").forEach((b) => b.setAttribute("aria-pressed", b.dataset.src === "" ? String(!state.src.size) : String(state.src.has(b.dataset.src))));
  }
  function reset() {
    state.q = ""; state.src.clear(); state.plat = state.tac = state.cat = ""; state.onlyQ = false; state.shown = PAGE;
    $("#searchInput").value = ""; $("#fPlatform").value = $("#fTactic").value = $("#fCategory").value = ""; $("#fQueries").checked = false;
    syncSrc(); apply();
  }

  /* ---------------------------------------------------------------- events */
  function bind() {
    let t;
    $("#searchInput").addEventListener("input", (e) => { clearTimeout(t); t = setTimeout(() => { state.q = e.target.value; state.shown = PAGE; apply(); }, 140); });
    // Search button / Enter: run the search now and jump to the results
    $("#searchForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      clearTimeout(t);
      state.q = $("#searchInput").value; state.shown = PAGE;
      await apply();
      $("#searchInput").blur();
      goResults();
    });
    $("#searchHint").addEventListener("click", (e) => { if (e.target.closest("[data-go]")) goResults(); });
    const sel = (id, key) => $(id).addEventListener("change", (e) => { state[key] = e.target.value; state.shown = PAGE; apply(); });
    sel("#fPlatform", "plat"); sel("#fTactic", "tac"); sel("#fCategory", "cat"); sel("#fSort", "sort");
    $("#fQueries").addEventListener("change", (e) => { state.onlyQ = e.target.checked; state.shown = PAGE; apply(); });
    $("#sourceFilters").addEventListener("click", (e) => {
      const b = e.target.closest("[data-src]"); if (!b) return;
      const s = b.dataset.src;
      if (!s) state.src.clear(); else state.src.has(s) ? state.src.delete(s) : state.src.add(s);
      state.shown = PAGE; syncSrc(); apply();
    });
    $("#sourceTiles").addEventListener("click", (e) => {
      const b = e.target.closest("[data-tile]"); if (!b) return;
      state.src = new Set([b.dataset.tile]); state.shown = PAGE; syncSrc(); apply();
      $("#library").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
    });
    $("#moreBtn").addEventListener("click", () => { state.shown += PAGE; render(); });
    $("#resetBtn").addEventListener("click", reset);
    $("#shareBtn").addEventListener("click", () => copyText(location.origin + urlFor(null), "Link to this search copied"));
    $("#csvBtn").addEventListener("click", exportCsv);
    $("#jsonBtn").addEventListener("click", exportJson);
    document.addEventListener("click", (e) => {
      const a = e.target.closest("[data-entry]");
      if (a && !e.ctrlKey && !e.metaKey && !e.shiftKey) { e.preventDefault(); openEntry(a.dataset.entry, a); return; }
      if (e.target.closest("[data-reset]")) reset();
      const tr = e.target.closest("[data-try]");
      if (tr) { state.q = tr.dataset.try; $("#searchInput").value = state.q; state.shown = PAGE; apply().then(goResults); }
    });
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); $("#searchInput").focus(); $("#searchInput").select(); }
      if ($("#modal").hidden) return;
      if (e.key === "Escape") closeModal();
      if (e.key === "Tab") trap(e);
    });
    $("#modalClose").addEventListener("click", closeModal);
    $("#modal").addEventListener("click", (e) => { if (e.target === $("#modal")) closeModal(); });
    window.addEventListener("popstate", () => { const id = new URLSearchParams(location.search).get("entry"); if (!id && !$("#modal").hidden) closeModal(false); });
  }

  /* ---------------------------------------------------------------- detail */
  let currentEntry = null, lastFocus = null, currentRec = null;

  async function openEntry(id, trigger, push = true) {
    const r = state.all.find((x) => x.id === id);
    if (!r) { toast("That entry no longer exists in the data."); return; }
    lastFocus = trigger || document.activeElement;
    currentEntry = id;
    if (push) history.pushState(null, "", urlFor(id));
    $("#modalTitle").textContent = r.n;
    $("#modalSource").innerHTML = srcTag(r.s);
    $("#modalDesc").textContent = r.d;
    $("#tabs").innerHTML = "";
    $("#tabPanel").innerHTML = '<p class="text-zinc-500 code-font text-sm">Loading…</p>';
    $("#modalSide").innerHTML = "";
    $("#modal").hidden = false;
    document.body.style.overflow = "hidden";
    $("#modalClose").focus();
    try {
      const all = await detailFile(r.f);
      const d = all[id];
      if (!d || currentEntry !== id) return;
      currentRec = d;
      renderDetail(d);
    } catch (e) {
      $("#tabPanel").innerHTML = `<p class="text-zinc-400">Details could not be loaded. <a class="underline" href="${esc(SRC[r.s]?.site || "")}" target="_blank" rel="noopener">Open the ${esc(r.s)} site</a>.</p>`;
    }
  }

  function renderDetail(d) {
    $("#modalDesc").textContent = d.description || "";
    const tabs = [];
    if (d.abuse.length) tabs.push(["abuse", `Abuse examples (${d.abuse.length})`]);
    tabs.push(["kql", "KQL · Defender"], ["cql", "CQL · CrowdStrike"]);
    if (d.detections.length || d.detection_notes) tabs.push(["det", "Detections & references"]);
    if (d.extra && Object.keys(d.extra).length) tabs.push(["info", "Artifacts"]);
    $("#tabs").innerHTML = tabs.map(([k, l], i) => `<button class="tab px-3 sm:px-4 py-2.5 text-sm font-semibold text-zinc-400 border-b-2 border-transparent hover:text-white whitespace-nowrap" role="tab" id="tab-${k}" aria-selected="${i === 0}" data-tab="${k}">${esc(l)}</button>`).join("");
    $$("#tabs .tab").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
    $("#tabs").addEventListener("keydown", (e) => {
      if (!["ArrowRight", "ArrowLeft"].includes(e.key)) return;
      const bs = $$("#tabs .tab"); const i = bs.indexOf(document.activeElement);
      const n = bs[(i + (e.key === "ArrowRight" ? 1 : -1) + bs.length) % bs.length]; n.focus(); showTab(n.dataset.tab);
    });
    showTab(tabs[0][0]);

    const techRows = d.mitre.map((m) => {
      const a = state.attack[m] || state.attack[m.split(".")[0]];
      return `<li><a class="code-font text-cyan-300 hover:underline" href="https://attack.mitre.org/techniques/${esc(m.replace(".", "/"))}/" target="_blank" rel="noopener">${esc(m)}</a> <span class="text-zinc-300">${esc(a?.n || "")}</span>${a?.t?.length ? `<div class="text-[11px] text-zinc-500">${esc(a.t.join(", "))}</div>` : ""}</li>`;
    }).join("");
    $("#modalSide").innerHTML = `
      <div><h3 class="text-xs font-bold text-zinc-500 uppercase tracking-widest mb-2">MITRE ATT&amp;CK</h3>${techRows ? `<ul class="space-y-2 text-sm">${techRows}</ul>` : '<p class="text-sm text-zinc-500">Not provided by the source.</p>'}</div>
      ${d.category.length ? `<div><h3 class="text-xs font-bold text-zinc-500 uppercase tracking-widest mb-2">Category / functions</h3><div class="flex flex-wrap gap-1.5">${d.category.map((c) => `<span class="text-xs bg-zinc-800 border border-zinc-700 px-2.5 py-1 rounded-md text-zinc-300 font-mono">${esc(c)}</span>`).join("")}</div></div>` : ""}
      <dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
        <dt class="text-zinc-500">Platform</dt><dd class="text-zinc-300">${esc(d.platform)}</dd>
        <dt class="text-zinc-500">Source</dt><dd class="text-zinc-300">${esc(d.source)} · ${esc(SRC[d.source]?.license || "")}</dd>
        ${d.updated ? `<dt class="text-zinc-500">Updated</dt><dd class="text-zinc-300">${esc(fmtDate(d.updated))}</dd>` : ""}
      </dl>
      <div class="pt-4 border-t border-zinc-800/60 space-y-2">
        ${safeUrl(d.url) ? `<a href="${esc(d.url)}" target="_blank" rel="noopener" class="w-full flex items-center justify-center gap-2 bg-white/5 hover:bg-white/10 text-white border border-white/10 py-3 rounded-xl transition font-semibold text-sm">View on ${esc(d.source.replace(" (curated)", ""))} <i class="fas fa-external-link-alt text-xs text-zinc-400" aria-hidden="true"></i></a>` : ""}
        <button id="copyEntry" class="w-full flex items-center justify-center gap-2 bg-transparent hover:bg-white/5 text-zinc-300 border border-white/10 py-3 rounded-xl transition font-semibold text-sm"><i class="fas fa-link text-xs" aria-hidden="true"></i> Copy link to this entry</button>
      </div>
      <p class="text-xs text-zinc-500">Not malicious by itself: judge each hit by who ran it, where, and why.</p>`;
    $("#copyEntry").addEventListener("click", () => copyText(location.origin + urlFor(d.id), "Link to this entry copied"));
  }

  function codeBlock(text, title, label, extra = "") {
    const badge = label === "source-provided"
      ? '<span class="tag border border-emerald-500/40 text-emerald-300 bg-emerald-500/10">source-provided</span>'
      : label ? `<span class="tag border border-amber-500/40 text-amber-300 bg-amber-500/10">${esc(label)}</span>` : "";
    return `<div class="bg-black/50 rounded-xl border border-zinc-800/80 overflow-hidden mb-4">
      <div class="flex flex-wrap justify-between items-center gap-2 bg-zinc-900/60 px-4 py-2.5 border-b border-zinc-800/80">
        <span class="flex items-center gap-2 text-xs font-bold text-zinc-400 uppercase tracking-widest"><i class="fas fa-code text-cyan-500" aria-hidden="true"></i>${esc(title)} ${badge}</span>
        <button class="copy-btn text-xs bg-zinc-800 hover:bg-zinc-700 text-white px-3 py-2 rounded transition flex items-center gap-2"><i class="far fa-copy" aria-hidden="true"></i> Copy</button>
      </div>${extra}
      <pre class="p-4 overflow-x-auto"><code class="code-font text-[13px] text-emerald-400 whitespace-pre">${esc(text)}</code></pre></div>`;
  }

  function showTab(k) {
    const d = currentRec;
    $$("#tabs .tab").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.tab === k)));
    $("#tabPanel").setAttribute("aria-labelledby", "tab-" + k);
    let html = "";
    if (k === "abuse") {
      html = `<p class="text-xs text-zinc-500 mb-3"><i class="fas fa-shield-halved mr-1" aria-hidden="true"></i>Examples are as published by ${esc(d.source)}, with URLs, IPs and domains defanged. Replace placeholders with real values only in a test environment.</p>` +
        d.abuse.map((a) => `<div class="mb-4">${a.context ? `<p class="text-xs font-semibold text-cyan-300 uppercase tracking-wider mb-1">${esc(a.context)}</p>` : ""}${a.description ? `<p class="text-sm text-zinc-300 mb-2">${esc(a.description)}</p>` : ""}${a.command ? codeBlock(a.command, "Command", "") : ""}</div>`).join("");
    } else if (k === "kql" || k === "cql") {
      const qq = d.queries[k];
      if (qq) {
        html = codeBlock(qq.text, k === "kql" ? "Microsoft Defender XDR (KQL)" : "CrowdStrike Falcon (CQL)", qq.label,
          qq.note ? `<p class="px-4 pt-3 text-xs text-zinc-400">${esc(qq.note)}</p>` : "") +
          `<div class="rounded-xl border border-amber-500/20 bg-amber-500/5 p-4 text-sm text-zinc-300 mb-3"><b class="text-amber-300">Likely false positives.</b> ${esc(qq.fp)}</div>` +
          (qq.label !== "source-provided" ? `<p class="text-xs text-zinc-500">Starter query: finds first hits for this ${esc(d.source)} entry, built from its names, hashes or domains. Not tested in a live tenant; check field names in your console.</p>` : "") +
          `<p class="text-xs text-zinc-400 mt-2"><i class="fas fa-crosshairs text-cyan-400 mr-1" aria-hidden="true"></i>For full hunts, see <a class="text-cyan-300 underline" href="https://indocanadian416.github.io/CyberDetect/" target="_blank" rel="noopener">CyberDetect</a> and <a class="text-cyan-300 underline" href="https://indocanadian416.github.io/THQV/" target="_blank" rel="noopener">THQV</a>.</p>`;
      } else {
        html = `<div class="rounded-xl border border-zinc-800 p-5 text-sm text-zinc-400"><p class="text-zinc-200 font-semibold mb-1">No ${k === "kql" ? "KQL" : "CQL"} query for this entry.</p>
          <p>${esc(d.detection_notes || `${d.source} doesn't provide one, and there isn't a reliable field to build one from without guessing.`)}</p>
          ${d.detections.length ? '<p class="mt-2">See the <b>Detections &amp; references</b> tab for source-provided rules.</p>' : ""}</div>`;
      }
    } else if (k === "det") {
      html = (d.detection_notes ? `<p class="text-sm text-zinc-300 mb-4">${esc(d.detection_notes)}</p>` : "") +
        (d.detections.length ? `<ul class="space-y-2">${d.detections.map((x) => `<li class="flex flex-wrap items-center gap-2 text-sm"><span class="tag border border-emerald-500/40 text-emerald-300 bg-emerald-500/10">${esc(x.label)}</span>${safeUrl(x.url) ? `<a class="text-cyan-300 hover:underline break-all" href="${esc(x.url)}" target="_blank" rel="noopener">${esc(x.type || x.url)}</a>` : esc(x.type)}</li>`).join("")}</ul>` : "");
    } else if (k === "info") {
      const e = d.extra;
      const rows = [];
      if (e.paths?.length) rows.push(["Paths", e.paths]);
      if (e.executables?.length) rows.push(["Executables", e.executables]);
      if (e.installation_paths?.length) rows.push(["Installation paths", e.installation_paths]);
      if (e.domains?.length) rows.push(["Domains (from LOLRMM)", e.domains]);
      if (e.website) rows.push(["Vendor website", [e.website]]);
      if (e.files?.length) rows.push(["Files the tool reads", e.files]);
      if (e.sinks?.length) rows.push(["Sinks", e.sinks]);
      if (e.toolsets?.length) rows.push(["Toolsets", e.toolsets]);
      if (e.serial) rows.push(["Certificate serial", [e.serial]], ["Issuer", [e.issuer]], ["Status", [e.status]]);
      if (e.tags?.length) rows.push(["Driver names", e.tags]);
      if (e.verified) rows.push(["Verified by LOLDrivers", [e.verified]]);
      if (e.resources?.length) rows.push(["Resources", e.resources]);
      html = rows.map(([l, vals]) => `<div class="mb-4"><h3 class="text-xs font-bold text-zinc-500 uppercase tracking-widest mb-1.5">${esc(l)}</h3><ul class="text-sm text-zinc-300 code-font space-y-1 break-all">${vals.map((v) => `<li>${safeUrl(v) ? `<a class="text-cyan-300 hover:underline" href="${esc(v)}" target="_blank" rel="noopener">${esc(v)}</a>` : esc(v)}</li>`).join("")}</ul></div>`).join("");
      if (e.samples?.length) {
        html += `<h3 class="text-xs font-bold text-zinc-500 uppercase tracking-widest mb-1.5">Known samples (${e.sample_count}${e.sample_count > e.samples.length ? `, first ${e.samples.length} shown` : ""})</h3>
          <div class="overflow-x-auto rounded-xl border border-zinc-800"><table class="w-full text-xs code-font"><thead class="text-zinc-400 bg-zinc-900/60"><tr><th class="p-2 text-left">File</th><th class="p-2 text-left">Company</th><th class="p-2 text-left">SHA256</th></tr></thead><tbody>
          ${e.samples.map((x) => `<tr class="border-t border-zinc-800/60"><td class="p-2 text-zinc-300">${esc(x.Filename || x.OriginalFilename || "")}</td><td class="p-2 text-zinc-400">${esc(x.Company || "")}</td><td class="p-2 text-zinc-300 break-all">${esc(x.SHA256 || "")}</td></tr>`).join("")}
          </tbody></table></div>`;
      }
    }
    $("#tabPanel").innerHTML = html;
    $$("#tabPanel .copy-btn").forEach((b) => b.addEventListener("click", () => copyFrom(b)));
  }

  function closeModal(push = true) {
    $("#modal").hidden = true;
    document.body.style.overflow = "";
    currentEntry = null; currentRec = null;
    if (push) writeUrl(null);
    if (lastFocus && document.contains(lastFocus)) lastFocus.focus();
  }
  function trap(e) {
    const f = $$('#modal button, #modal a[href], #modal [tabindex]:not([tabindex="-1"])').filter((x) => x.offsetParent !== null);
    if (!f.length) return;
    const first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }

  /* ---------------------------------------------------------------- copy / export */
  async function copyFrom(btn) {
    const text = btn.closest("div.rounded-xl").querySelector("code").textContent;
    try {
      await navigator.clipboard.writeText(text);
      const old = btn.innerHTML;
      btn.innerHTML = '<i class="fas fa-check text-emerald-400" aria-hidden="true"></i> Copied';
      setTimeout(() => { btn.innerHTML = old; }, 1800);
    } catch { toast("Copy failed. Select the text and copy it manually."); }
  }
  async function copyText(text, msg) {
    try { await navigator.clipboard.writeText(text); toast(msg); } catch { toast("Copy failed: " + text); }
  }
  function toast(msg) {
    const t = $("#toast"); t.textContent = msg; t.hidden = false;
    clearTimeout(toast.t); toast.t = setTimeout(() => { t.hidden = true; }, 2400);
  }
  function download(name, text, type) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type }));
    a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }
  async function fullRecords() {
    const files = [...new Set(state.view.map((r) => r.f))];
    const maps = Object.fromEntries(await Promise.all(files.map(async (f) => [f, await detailFile(f)])));
    return state.view.map((r) => maps[r.f][r.id]).filter(Boolean);
  }
  async function exportCsv() {
    if (!state.view.length) return toast("Nothing to export.");
    toast("Preparing CSV…");
    const recs = await fullRecords();
    const cols = ["name", "source", "platform", "category", "description", "mitre_attack", "tactics", "abuse_example", "detection_notes", "kql", "cql", "official_url", "last_updated"];
    // Prefix cells that start with = + - @ so spreadsheets don't run them as formulas
    const cell = (v) => { let s = String(v ?? ""); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
    const rows = recs.map((d) => {
      const tac = [...new Set(d.mitre.flatMap((m) => (state.attack[m] || state.attack[m.split(".")[0]])?.t || []))];
      return [d.name, d.source, d.platform, d.category.join("; "), d.description, d.mitre.join("; "), tac.join("; "), d.abuse[0]?.command || "", d.detection_notes,
        d.queries.kql?.text || "", d.queries.cql?.text || "", d.url, d.updated].map(cell).join(",");
    });
    download(`lolhunter-${stamp()}.csv`, "\ufeff" + cols.join(",") + "\n" + rows.join("\n"), "text/csv;charset=utf-8");
  }
  async function exportJson() {
    if (!state.view.length) return toast("Nothing to export.");
    toast("Preparing JSON…");
    const recs = await fullRecords();
    download(`lolhunter-${stamp()}.json`, JSON.stringify({ exported: new Date().toISOString(), filters: Object.fromEntries(new URLSearchParams(urlFor(null).split("?")[1] || "")), count: recs.length,
      note: "Data from the credited Living-off-the-Land projects under their licenses; indicators defanged; generated queries untested.", entries: recs }, null, 2), "application/json");
  }
  function stamp() { const d = new Date(); return `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, "0")}${String(d.getDate()).padStart(2, "0")}`; }

  load();
})();
