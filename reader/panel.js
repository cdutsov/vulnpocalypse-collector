"use strict";

const form = document.querySelector("#open-report");
const status = document.querySelector("#status");
const output = document.querySelector("#report");
const button = document.querySelector("#open-button");
const generate = document.querySelector("#generate-key");
const keyInput = document.querySelector("#key-file");
const worker = "http://68.164.5.122:18429";
let busy = false;

async function startVerifier() {
  const go = new Go();
  const response = await fetch("reader.wasm");
  if (!response.ok) throw new Error("Could not load the local verifier.");
  const wasm = await WebAssembly.instantiate(await response.arrayBuffer(), go.importObject);
  void go.run(wasm.instance);
  if (typeof globalThis.vulnpocalypseOpen !== "function" || typeof globalThis.vulnpocalypsePublicKey !== "function") {
    throw new Error("Could not start the local verifier.");
  }
  status.textContent = "";
  button.disabled = false;
  generate.disabled = false;
}

async function fileBytes(input, limit) {
  const file = input.files[0];
  if (!file || file.size > limit) throw new Error("A required file is missing or exceeds its size limit.");
  return new Uint8Array(await file.arrayBuffer());
}

async function responseBytes(response, limit) {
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
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

async function download() {
  const input = document.querySelector("#report-file");
  const limit = 128 * 1024 * 1024;
  if (input.files.length > 0) return fileBytes(input, limit);

  const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
  const page = new URL(tab?.url || "about:blank");
  if (page.origin !== "https://vulnpocalypse.ch" || !/^\/dashboard\/servers\/\d+$/.test(page.pathname)) {
    throw new Error("Open a server page on vulnpocalypse.ch or choose an encrypted report file.");
  }
  const response = await fetch(page.origin + page.pathname + "/encrypted-report", {
    credentials: "include", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(20000),
  });
  return responseBytes(response, limit);
}

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}

const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
const rank = severity => {
  const i = severities.indexOf(String(severity).toUpperCase());
  return i < 0 ? severities.length - 1 : i;
};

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

function advisory(item) {
  const li = element("li");
  const severity = String(item.Severity ?? "unknown").toLowerCase();
  li.append(element("span", severity, `sev sev-${severities.includes(severity.toUpperCase()) ? severity : "unknown"}`), " ");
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

function render(report) {
  const name = report.report?.server?.name;
  if (name) output.append(element("h2", name));
  const all = (report.targets ?? []).flatMap(place => (place.results ?? []).flatMap(r => r.Vulnerabilities ?? []));
  output.append(element("p", all.length ? `${all.length} findings: ${counts(all)}` : "No findings.", "muted"));
  for (const place of report.targets ?? []) {
    const findings = (place.results ?? []).flatMap(result => result.Vulnerabilities ?? []);
    const section = element("details");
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
    const section = element("details");
    section.append(element("summary", `Checks · ${failing} failing of ${checks.length}`));
    const list = element("ul");
    for (const check of sorted) {
      list.append(element("li", [String(check.status).toUpperCase(), check.id, check.evidence].filter(Boolean).join(" · ")));
    }
    section.append(list);
    output.append(section);
  }
}

function showPublicKey(publicKey) {
  document.querySelector("#public-key").textContent = publicKey;
  document.querySelector("#public-key-row").hidden = false;
}

document.querySelector("#copy-key").addEventListener("click", () => {
  void navigator.clipboard.writeText(document.querySelector("#public-key").textContent);
});

keyInput.addEventListener("change", async () => {
  document.querySelector("#public-key-row").hidden = true;
  if (!keyInput.files[0] || keyInput.files[0].size !== 32) return;
  const key = new Uint8Array(await keyInput.files[0].arrayBuffer());
  const result = globalThis.vulnpocalypsePublicKey(key);
  key.fill(0);
  if (result.error) status.textContent = result.error;
  else showPublicKey(result.publicKey);
});

generate.addEventListener("click", () => {
  const keys = globalThis.vulnpocalypseGenerateKey();
  if (keys.error) {
    status.textContent = keys.error;
    return;
  }
  const link = document.createElement("a");
  link.download = "vulnpocalypse-findings.key";
  link.href = URL.createObjectURL(new Blob([keys.privateKey], {type: "application/octet-stream"}));
  keys.privateKey.fill(0);
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 5000);
  showPublicKey(keys.publicKey);
  status.textContent = "Saved vulnpocalypse-findings.key. Choose it above to open reports.";
});

form.addEventListener("submit", async event => {
  event.preventDefault();
  if (busy) return;
  busy = true;
  button.disabled = true;
  output.replaceChildren();
  status.textContent = "Verifying the worker…";
  let key;
  try {
    key = await fileBytes(keyInput, 32);
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    const evidence = await responseBytes(await fetch(worker + "/attest", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({nonce: btoa(String.fromCharCode(...nonce))}),
      credentials: "omit", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(15000),
    }), 8192);
    const ciphertext = await download();
    const result = await globalThis.vulnpocalypseOpen(nonce, evidence, key, ciphertext);
    if (result.error) throw new Error(result.error);
    render(JSON.parse(result.report));
    status.textContent = "Worker and report signature verified.";
  } catch (error) {
    status.textContent = error.message || "Could not open the report.";
  } finally {
    if (key) key.fill(0);
    button.disabled = false;
    busy = false;
  }
});

startVerifier().catch(error => { status.textContent = error.message; });
