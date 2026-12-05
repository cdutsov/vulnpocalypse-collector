"use strict";

// Draws decrypted findings: the changes since the previous scan, the findings
// of each place grouped by package, and the checks. The server page of the
// website and the Vulnpocalypse Reader both use this file (reader/build.sh
// copies it).
(() => {
  const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
  const rank = severity => {
    const i = severities.indexOf(String(severity).toUpperCase());
    return i < 0 ? severities.length - 1 : i;
  };

  function element(tag, text, className) {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  function counts(findings) {
    const n = new Map();
    for (const f of findings) n.set(rank(f.Severity), (n.get(rank(f.Severity)) ?? 0) + 1);
    return [...n.entries()].sort((a, b) => a[0] - b[0])
      .map(([i, c]) => `${c} ${severities[i].toLowerCase()}`).join(", ");
  }

  // advisoryURL: the CVE record at cve.org, or the link Trivy gives; never a
  // page of the website, which would learn what the server is affected by
  function advisoryURL(item) {
    const id = String(item.VulnerabilityID ?? "");
    if (/^CVE-\d{4}-\d{4,}$/.test(id)) return `https://www.cve.org/CVERecord?id=${id}`;
    try {
      const url = new URL(item.PrimaryURL ?? "");
      if (url.protocol === "https:" && url.hostname !== "vulnpocalypse.ch") return url.href;
    } catch { /* no link */ }
    return "";
  }

  function shortTitle(text) {
    // Trivy titles can repeat their prefix: "util-linux: util-linux: ..."
    const t = String(text ?? "").replace(/\s+/g, " ").trim().replace(/^([^:]{1,40}): \1: /, "$1: ");
    if (t.length <= 110) return t;
    const cut = t.slice(0, 110);
    const space = cut.lastIndexOf(" ");
    return (space > 55 ? cut.slice(0, space) : cut).replace(/[ ,.;:-]+$/, "") + "…";
  }

  function advisory(item, prefix) {
    const li = element("li");
    const severity = String(item.Severity ?? "unknown").toLowerCase();
    li.append(element("span", severity, `sev sev-${severities.includes(severity.toUpperCase()) ? severity : "unknown"}`), " ");
    if (prefix) li.append(prefix);
    const href = advisoryURL(item);
    if (href) {
      const a = element("a", item.VulnerabilityID);
      a.href = href;
      a.target = "_blank";
      a.rel = "noreferrer noopener";
      li.append(a);
    } else {
      li.append(element("span", item.VulnerabilityID));
    }
    const title = shortTitle(item.Title || item.Description);
    if (title) li.append(`: ${title}`);
    return li;
  }

  // packages groups the findings of a place by package and installed version,
  // most severe first.
  function packages(findings) {
    const groups = new Map();
    for (const f of findings) {
      const key = `${f.PkgName}\u0000${f.InstalledVersion}`;
      if (!groups.has(key)) groups.set(key, {name: f.PkgName, installed: f.InstalledVersion, fixed: new Set(), items: []});
      const g = groups.get(key);
      g.items.push(f);
      if (f.FixedVersion) g.fixed.add(f.FixedVersion);
    }
    for (const g of groups.values()) {
      g.items.sort((a, b) => rank(a.Severity) - rank(b.Severity) || String(a.VulnerabilityID).localeCompare(String(b.VulnerabilityID)));
      g.top = rank(g.items[0].Severity);
    }
    return [...groups.values()].sort((a, b) => a.top - b.top || b.items.length - a.items.length || a.name.localeCompare(b.name));
  }

  const placeFindings = place => (place.results ?? []).flatMap(result => result.Vulnerabilities ?? []);

  // entries lists each finding once per place, package, version and advisory.
  function entries(report) {
    const out = new Map();
    for (const place of report?.targets ?? []) {
      for (const f of placeFindings(place)) {
        out.set([place.target, f.PkgName, f.InstalledVersion, f.VulnerabilityID].join("\u0000"), {place: place.target, item: f});
      }
    }
    return out;
  }

  function date(value) {
    const d = new Date(value ?? "");
    return Number.isNaN(d.getTime()) ? "" : d.toISOString().slice(0, 16).replace("T", " ") + " UTC";
  }

  function changes(output, report, options) {
    const section = element("section", "", "changes");
    section.append(element("h3", "Changes since the previous scan"));
    if (options.previousError) {
      section.append(element("p", `The previous scan could not be opened: ${options.previousError}`, "muted"));
      output.append(section);
      return;
    }
    if (!options.previous) {
      section.append(element("p", "There is no previous scan yet. The next scan shows what changed.", "muted"));
      output.append(section);
      return;
    }
    const now = entries(report);
    const before = entries(options.previous);
    const added = [...now.entries()].filter(([key]) => !before.has(key)).map(([, v]) => v);
    const gone = [...before.entries()].filter(([key]) => !now.has(key)).map(([, v]) => v);
    const when = date(options.previousScannedAt);
    section.append(element("p", `${when ? `Since ${when}: ` : ""}${added.length} new, ${gone.length} gone.`, "muted"));
    const list = (items, label, open) => {
      if (items.length === 0) return;
      items.sort((a, b) => rank(a.item.Severity) - rank(b.item.Severity) || a.place.localeCompare(b.place));
      const block = element("details");
      block.open = open;
      block.append(element("summary", `${label} (${items.length}${items.length ? `: ${counts(items.map(e => e.item))}` : ""})`));
      const ul = element("ul");
      for (const e of items) ul.append(advisory(e.item, `${e.place} · ${e.item.PkgName} ${e.item.InstalledVersion} · `));
      block.append(ul);
      section.append(block);
    };
    list(added, "New", true);
    list(gone, "Gone", false);
    output.append(section);
  }

  // render draws the decrypted report into output. options: previous (the
  // decrypted previous report), previousError, previousScannedAt.
  function render(output, report, options = {}) {
    const name = report.report?.server?.name;
    if (name) output.append(element("h2", name));
    const all = (report.targets ?? []).flatMap(placeFindings);
    output.append(element("p", all.length ? `${all.length} findings: ${counts(all)}` : "No findings.", "muted"));
    changes(output, report, options);
    for (const place of report.targets ?? []) {
      const findings = placeFindings(place);
      const section = element("details", "", "place");
      section.open = findings.length > 0 && packages(findings)[0].top <= 1;
      section.append(element("summary", `${place.target} · ${findings.length ? `${findings.length} findings (${counts(findings)})` : "no findings"}`));
      if (place.error) section.append(element("p", place.error));
      for (const g of packages(findings)) {
        const block = element("div", "", "pkg");
        const fix = g.fixed.size ? `fixed in ${[...g.fixed].join(", ")}` : "no fix yet";
        block.append(element("span", g.name, "pkg-name"), ` ${g.installed} · ${fix}`);
        const list = element("ul");
        for (const item of g.items) list.append(advisory(item));
        block.append(list);
        section.append(block);
      }
      output.append(section);
    }
    const checks = report.report?.checks ?? [];
    if (checks.length > 0) {
      const order = {fail: 0, warn: 1, unknown: 2, skip: 3, pass: 4};
      const sorted = [...checks].sort((a, b) => (order[a.status] ?? 5) - (order[b.status] ?? 5));
      const failing = checks.filter(c => c.status === "fail").length;
      const section = element("details", "", "place");
      section.append(element("summary", `Checks · ${failing} failing of ${checks.length}`));
      const list = element("ul");
      for (const check of sorted) {
        list.append(element("li", [String(check.status).toUpperCase(), check.id, check.evidence].filter(Boolean).join(" · ")));
      }
      section.append(list);
      output.append(section);
    }
  }

  // open runs the verifier: it checks the worker and opens the download and
  // the previous result in it. evidence and download are bytes, key the
  // findings key.
  async function open(nonce, evidence, key, download) {
    const result = await globalThis.vulnpocalypseOpen(nonce, evidence, key, download);
    if (result.error) throw new Error(result.error);
    let previousScannedAt = "";
    try {
      previousScannedAt = JSON.parse(new TextDecoder().decode(download)).previous?.scanned_at ?? "";
    } catch { /* the verifier read it */ }
    return {
      report: JSON.parse(result.report),
      options: {
        previous: result.previous ? JSON.parse(result.previous) : null,
        previousError: result.previousError || "",
        previousScannedAt,
      },
    };
  }

  // bytes reads a response of at most limit bytes.
  async function bytes(response, limit) {
    if (!response.ok || !response.body) throw new Error(`The service returned HTTP ${response.status}.`);
    const reader = response.body.getReader();
    const chunks = [];
    let size = 0;
    try {
      for (;;) {
        const {done, value} = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > limit) throw new Error("The response exceeds its size limit.");
        chunks.push(value);
      }
    } finally {
      await reader.cancel();
    }
    const out = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return out;
  }

  globalThis.VulnpocalypseFindings = {render, open, bytes, downloadLimit: 256 * 1024 * 1024};
})();
