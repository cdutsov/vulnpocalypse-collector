"use strict";

const form = document.querySelector("#open-report");
const status = document.querySelector("#status");
const output = document.querySelector("#report");
const button = document.querySelector("#open-button");
const generate = document.querySelector("#generate-key");
let busy = false;

async function startVerifier() {
  const go = new Go();
  const response = await fetch("reader.wasm");
  if (!response.ok) throw new Error("Could not load the local verifier.");
  const wasm = await WebAssembly.instantiate(await response.arrayBuffer(), go.importObject);
  void go.run(wasm.instance);
  if (typeof globalThis.vulnpocalypseOpen !== "function") {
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
  const limit = 37 * 1024 * 1024;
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

function element(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}

function render(report) {
  const name = report.report?.server?.name;
  if (name) output.append(element("h2", name));
  for (const place of report.targets ?? []) {
    const findings = (place.results ?? []).flatMap(result => result.Vulnerabilities ?? []);
    const section = element("details", "");
    section.append(element("summary", `${place.target} · ${findings.length} findings`));
    const list = element("ul", "");
    for (const item of findings) {
      const fix = item.FixedVersion ? ` → ${item.FixedVersion}` : "";
      list.append(element("li", `${item.Severity} · ${item.VulnerabilityID} · ${item.PkgName} ${item.InstalledVersion}${fix}`));
    }
    if (place.error) section.append(element("p", place.error));
    section.append(list);
    output.append(section);
  }
  const checks = report.report?.checks ?? [];
  if (checks.length > 0) {
    const section = element("details", "");
    section.append(element("summary", "Local checks"));
    const list = element("ul", "");
    for (const check of checks) {
      list.append(element("li", [check.status, check.id, check.evidence].filter(Boolean).join(" · ")));
    }
    section.append(list);
    output.append(section);
  }
}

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
  document.querySelector("#public-key").value = keys.publicKey;
  document.querySelector("#public-key-label").hidden = false;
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
    const policy = await fileBytes(document.querySelector("#policy-file"), 32768);
    const config = JSON.parse(new TextDecoder().decode(policy));
    const worker = new URL(config.endpoint);
    if (worker.origin !== "http://68.164.5.122:18429" || worker.username || worker.password ||
        worker.pathname !== "/" || worker.search || worker.hash) {
      throw new Error("The policy endpoint is outside this reader build.");
    }
    key = await fileBytes(document.querySelector("#key-file"), 32);
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    const evidence = await responseBytes(await fetch(worker.origin + "/attest", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({nonce: btoa(String.fromCharCode(...nonce))}),
      credentials: "omit", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(15000),
    }), 8192);
    const ciphertext = await download();
    const result = await globalThis.vulnpocalypseOpen(policy, nonce, evidence, key, ciphertext);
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
