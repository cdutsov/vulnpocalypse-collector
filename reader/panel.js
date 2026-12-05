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

async function download() {
  const input = document.querySelector("#report-file");
  const limit = F.downloadLimit;
  if (input.files.length > 0) return fileBytes(input, limit);

  const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
  const page = new URL(tab?.url || "about:blank");
  if (page.origin !== "https://vulnpocalypse.ch" || !/^\/dashboard\/servers\/\d+$/.test(page.pathname)) {
    throw new Error("Open a server page on vulnpocalypse.ch or choose an encrypted report file.");
  }
  const response = await fetch(page.origin + page.pathname + "/encrypted-report", {
    credentials: "include", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(20000),
  });
  return F.bytes(response, limit);
}

const F = globalThis.VulnpocalypseFindings;

const b64 = bytes => btoa(String.fromCharCode(...bytes));

// findingsKey is the chosen key file, kept in the Reader when "Keep" is on,
// or else the key the Reader keeps.
async function findingsKey() {
  if (keyInput.files.length > 0) {
    const key = await fileBytes(keyInput, 32);
    if (document.querySelector("#remember").checked) {
      await chrome.storage.local.set({findingsKey: b64(key)});
      document.querySelector("#forget").hidden = false;
    }
    return key;
  }
  const {findingsKey: kept} = await chrome.storage.local.get("findingsKey");
  if (typeof kept !== "string" || kept.length !== 44) throw new Error("Choose the findings key file.");
  return Uint8Array.from(atob(kept), c => c.charCodeAt(0));
}

document.querySelector("#forget").addEventListener("click", async () => {
  await chrome.storage.local.remove("findingsKey");
  document.querySelector("#forget").hidden = true;
  status.textContent = "The Reader no longer keeps the key.";
});

chrome.storage.local.get("findingsKey").then(({findingsKey: kept}) => {
  if (typeof kept === "string") document.querySelector("#forget").hidden = false;
});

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
    key = await findingsKey();
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    const evidence = await F.bytes(await fetch(worker + "/attest", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({nonce: btoa(String.fromCharCode(...nonce))}),
      credentials: "omit", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(15000),
    }), 8192);
    const ciphertext = await download();
    const opened = await F.open(nonce, evidence, key, ciphertext);
    F.render(output, opened.report, opened.options);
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
