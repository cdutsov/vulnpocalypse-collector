"use strict";

const F = globalThis.VulnpocalypseFindings;
const status = document.querySelector("#status");
const output = document.querySelector("#report");
const keyForm = document.querySelector("#key-form");
const forget = document.querySelector("#forget");
const server = location.hash.slice(1);

// The height goes to the page so it can size the frame; nothing else.
function resize() {
  parent.postMessage({height: document.body.scrollHeight}, "https://vulnpocalypse.ch");
}
new ResizeObserver(resize).observe(document.body);
document.addEventListener("toggle", resize, true);

async function startVerifier() {
  const go = new Go();
  const response = await fetch("reader.wasm");
  if (!response.ok) throw new Error("Could not load the verifier.");
  const wasm = await WebAssembly.instantiate(await response.arrayBuffer(), go.importObject);
  void go.run(wasm.instance);
  if (typeof globalThis.vulnpocalypseOpen !== "function") throw new Error("Could not start the verifier.");
}

const b64 = bytes => btoa(String.fromCharCode(...bytes));
const unb64 = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));

async function openFindings(key) {
  output.replaceChildren();
  status.textContent = "Checking the worker…";
  const nonce = crypto.getRandomValues(new Uint8Array(32));
  const answer = await chrome.runtime.sendMessage({type: "attest", nonce: b64(nonce)});
  if (!answer || answer.error) throw new Error(answer?.error || "Could not reach the worker.");
  status.textContent = "Opening the findings…";
  const download = await F.bytes(await fetch(`https://vulnpocalypse.ch/dashboard/servers/${server}/encrypted-report`, {
    credentials: "include", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(30000),
  }), F.downloadLimit);
  const opened = await F.open(nonce, new TextEncoder().encode(answer.evidence), key, download);
  F.render(output, opened.report, opened.options);
  status.textContent = "Worker and report signature checked by the Reader.";
}

async function run(key) {
  try {
    await openFindings(key);
  } catch (error) {
    status.textContent = error.message || "Could not open the findings.";
  } finally {
    key.fill(0);
    resize();
  }
}

keyForm.addEventListener("submit", async event => {
  event.preventDefault();
  const file = document.querySelector("#key-file").files[0];
  if (!file || file.size !== 32) {
    status.textContent = "Choose the findings key file (32 bytes).";
    return;
  }
  const key = new Uint8Array(await file.arrayBuffer());
  if (document.querySelector("#remember").checked) {
    await chrome.storage.local.set({findingsKey: b64(key)});
    forget.hidden = false;
  }
  keyForm.hidden = true;
  await run(key);
});

forget.addEventListener("click", async () => {
  await chrome.storage.local.remove("findingsKey");
  forget.hidden = true;
  output.replaceChildren();
  keyForm.hidden = false;
  status.textContent = "The Reader no longer keeps the key.";
  resize();
});

(async () => {
  if (!/^\d+$/.test(server)) throw new Error("This frame opens only on a server page.");
  await startVerifier();
  const {findingsKey} = await chrome.storage.local.get("findingsKey");
  if (typeof findingsKey === "string" && findingsKey.length === 44) {
    forget.hidden = false;
    await run(unb64(findingsKey));
  } else {
    keyForm.hidden = false;
    status.textContent = "";
    resize();
  }
})().catch(error => { status.textContent = error.message; resize(); });
