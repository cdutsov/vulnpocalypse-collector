"use strict";

chrome.sidePanel.setPanelBehavior({openPanelOnActionClick: true});

const worker = "http://68.164.5.122:18429";

// The frame of the Reader on a server page asks here for the answer of the
// worker to its nonce: a frame inside an HTTPS page cannot call the worker
// over plain HTTP. Only pages of this extension may ask.
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id || !sender.url?.startsWith(chrome.runtime.getURL("")) || message?.type !== "attest") return false;
  (async () => {
    const nonce = String(message.nonce ?? "");
    if (!/^[A-Za-z0-9+/]{43}=$/.test(nonce)) throw new Error("The nonce must be 32 bytes in base64.");
    const response = await fetch(worker + "/attest", {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({nonce}),
      credentials: "omit", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) throw new Error(`The worker returned HTTP ${response.status}.`);
    const text = await response.text();
    if (text.length > 8192) throw new Error("The answer of the worker exceeds its size limit.");
    return {evidence: text};
  })().then(reply, error => reply({error: error.message || "Could not reach the worker."}));
  return true;
});
