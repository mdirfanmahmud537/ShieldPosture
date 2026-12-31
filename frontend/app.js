"use strict";
const form = document.getElementById("scan-form");
const input = document.getElementById("domain");
const btn = document.getElementById("scan-btn");
const statusEl = document.getElementById("status");
const resultEl = document.getElementById("result");
let lastResult = null;
let scanSeq = 0;  // only the latest scan may render

const CATEGORY_LABELS = { tls: "HTTPS / TLS", headers: "Security headers",
  cookies: "Cookies", dns: "DNS / email", exposure: "Exposure" };

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// Numbers and statuses are coerced/whitelisted before they reach innerHTML,
// so no API field is ever interpolated raw (defence in depth: the report
// contains strings from the scanned site).
function num(v) { return Number(v) || 0; }
function statusClass(s) {
  return ["pass", "warn", "fail", "info"].includes(s) ? s : "info";
}

async function runScan(domain, refresh = false) {
  const seq = ++scanSeq;
  btn.disabled = true;
  document.getElementById("rescan").disabled = true;
  document.querySelectorAll(".chip").forEach(c => (c.disabled = true));
  statusEl.textContent = "Scanning " + domain + " — public, read-only checks…";
  // Free-tier hosting sleeps when idle; say so instead of looking stuck.
  const wakeTimer = setTimeout(() => {
    if (seq === scanSeq) {
      statusEl.textContent = "Still scanning " + domain +
        " — the free server may be waking up (first visit can take ~50s)…";
    }
  }, 8000);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 90000);
  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain, refresh }),
      signal: controller.signal,
    });
    const text = await res.text();
    let data = null;
    try { data = JSON.parse(text); } catch { /* non-JSON error page */ }
    if (!res.ok || !data) {
      throw new Error((data && data.error) ||
        "Scan failed (server returned " + res.status + "). Try again.");
    }
    if (seq !== scanSeq) return;  // a newer scan superseded this one
    lastResult = data;
    render(data);
    statusEl.textContent = "";
  } catch (err) {
    if (seq !== scanSeq) return;
    statusEl.textContent = err.name === "AbortError"
      ? "The scan timed out. Check the domain and try again."
      : err.message;
    resultEl.classList.add("hidden");
  } finally {
    clearTimeout(timer);
    clearTimeout(wakeTimer);
    if (seq === scanSeq) {
      btn.disabled = false;
      document.getElementById("rescan").disabled = false;
      document.querySelectorAll(".chip").forEach(c => (c.disabled = false));
    }
  }
}

function render(data) {
  document.getElementById("grade").textContent = data.grade;
  document.getElementById("score").textContent = data.score + " / 100";
  const arc = document.getElementById("dial-arc");
  const score = Math.min(100, Math.max(0, Number(data.score) || 0));
  arc.style.strokeDashoffset = String(326.7 * (1 - score / 100));
  arc.style.stroke = score >= 80 ? "#34d399" : score >= 50 ? "#fbbf24" : "#f87171";
  document.getElementById("result-domain").textContent = data.domain;
  let note = data.meta.note + " Scanned " +
    new Date(data.meta.scanned_at).toLocaleString() + ".";
  if (data.meta.final_url) {
    // Compare hostnames exactly: a substring test would treat
    // example.com.evil.com as "still example.com" and hide the redirect.
    let finalHost = null;
    try { finalHost = new URL(data.meta.final_url).hostname; } catch { /* keep null */ }
    if (finalHost && finalHost !== data.domain) {
      note += " Homepage redirected to " + data.meta.final_url + ".";
    }
  }
  if (data.meta.fetch_error) {
    note += " Warning: the homepage could not be fetched (" +
      data.meta.fetch_error + "), so header/cookie scores are incomplete.";
  }
  document.getElementById("result-note").textContent = note;

  document.getElementById("categories").innerHTML =
    Object.entries(data.categories).map(([key, c]) =>
      `<div class="cat"><div class="name">${esc(CATEGORY_LABELS[key] || key)}</div>
       <div class="val">${num(c.score)} / ${num(c.max)}</div>
       <div class="bar"><i style="width:${Math.min(100, Math.max(0, num(c.percent)))}%"></i></div></div>`).join("");

  document.getElementById("findings").innerHTML = data.findings.map(f => `
    <article class="finding ${statusClass(f.status)}">
      <div class="finding-head">
        <h3>${esc(f.title)}</h3>
        <span><span class="badge ${statusClass(f.status)}">${esc(f.status)}</span>
        <span class="pts">${num(f.points)} / ${num(f.max_points)} pts</span></span>
      </div>
      <p><strong>Observed:</strong> ${esc(f.what)}</p>
      <p><strong>Why it matters:</strong> ${esc(f.why)}</p>
      ${f.fix ? `<p><strong>Fix:</strong> ${esc(f.fix)}</p>` : ""}
      ${f.snippet ? `<div class="snippet"><button class="copy" type="button">Copy</button><code>${esc(f.snippet)}</code></div>` : ""}
    </article>`).join("");

  document.querySelectorAll(".copy").forEach(b => b.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(
        b.parentElement.querySelector("code").textContent);
      b.textContent = "Copied";
    } catch {
      b.textContent = "Copy failed";
    }
    setTimeout(() => (b.textContent = "Copy"), 1500);
  }));

  resultEl.classList.remove("hidden");
  resultEl.scrollIntoView({ behavior: "smooth", block: "start" });
}

form.addEventListener("submit", e => {
  e.preventDefault();
  const domain = input.value.trim();
  if (domain) runScan(domain);
});

document.querySelectorAll(".chip").forEach(chip =>
  chip.addEventListener("click", () => {
    input.value = chip.dataset.domain;
    runScan(chip.dataset.domain);
  }));

document.getElementById("rescan").addEventListener("click", () => {
  // Bypass the 1-hour result cache after fixing a header.
  if (lastResult) runScan(lastResult.domain, true);
});

document.getElementById("export").addEventListener("click", () => {
  if (!lastResult) return;
  const blob = new Blob([JSON.stringify(lastResult, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "shieldposture-" + lastResult.domain + ".json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
});
