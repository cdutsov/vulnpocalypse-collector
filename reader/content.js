"use strict";

// On a server page of vulnpocalypse.ch the Reader puts its own frame where
// the page would open the findings. The page cannot read the frame (another
// origin), and the findings key stays in the extension.
(() => {
  const section = document.getElementById("findings");
  const match = location.pathname.match(/^\/dashboard\/servers\/(\d+)$/);
  if (!section || !match || section.querySelector("iframe.reader-frame")) return;
  section.dataset.reader = "on";
  for (const id of ["findings-open", "findings-status", "findings-report"]) {
    const node = document.getElementById(id);
    if (node) {
      node.hidden = true;
      if (id === "findings-report") node.replaceChildren();
    }
  }
  const frame = document.createElement("iframe");
  frame.className = "reader-frame";
  frame.title = "Vulnpocalypse Reader";
  frame.src = chrome.runtime.getURL("frame.html") + "#" + match[1];
  section.append(frame);
  // The frame reports its height; nothing else is read from its messages.
  const origin = new URL(chrome.runtime.getURL("")).origin;
  window.addEventListener("message", event => {
    if (event.origin !== origin || event.source !== frame.contentWindow) return;
    const height = Number(event.data?.height);
    if (Number.isFinite(height) && height > 0 && height < 200000) frame.style.height = `${Math.ceil(height)}px`;
  });
})();
