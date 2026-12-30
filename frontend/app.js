"use strict";
const form = document.getElementById("scan-form");
const input = document.getElementById("domain");
const btn = document.getElementById("scan-btn");
const statusEl = document.getElementById("status");
const resultEl = document.getElementById("result");
let lastResult = null;

const CATEGORY_LABELS = { tls: "HTTPS / TLS", headers: "Security headers",
  cookies: "Cookies", dns: "DNS / email", exposure: "Exposure" };

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

async function runScan(domain) {
  btn.disabled = true;
  statusEl.textContent = "Scanning " + domain + " — public, read-only checks…";
  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Scan failed.");
    lastResult = data;
    render(data);
    statusEl.textContent = "";
  } catch (err) {
    statusEl.textContent = err.message;
    resultEl.classList.add("hidden");
  } finally {
    btn.disabled = false;
  }
}

function render(data) {
  document.getElementById("grade").textContent = data.grade;
  document.getElementById("score").textContent = data.score + " / 100";
  const arc = document.getElementById("dial-arc");
  arc.style.strokeDashoffset = String(326.7 * (1 - data.score / 100));
  arc.style.stroke = data.score >= 80 ? "#34d399" : data.score >= 50 ? "#fbbf24" : "#f87171";
  document.getElementById("result-domain").textContent = data.domain;
  document.getElementById("result-note").textContent =
    data.meta.note + " Scanned " + new Date(data.meta.scanned_at).toLocaleString() + ".";

  document.getElementById("categories").innerHTML =
    Object.entries(data.categories).map(([key, c]) =>
      `<div class="cat"><div class="name">${esc(CATEGORY_LABELS[key] || key)}</div>
       <div class="val">${c.score} / ${c.max}</div>
       <div class="bar"><i style="width:${c.percent}%"></i></div></div>`).join("");

  document.getElementById("findings").innerHTML = data.findings.map(f => `
    <article class="finding ${esc(f.status)}">
      <div class="finding-head">
        <h3>${esc(f.title)}</h3>
        <span><span class="badge ${esc(f.status)}">${esc(f.status)}</span>
        <span class="pts">${f.points} / ${f.max_points} pts</span></span>
      </div>
      <p><strong>Observed:</strong> ${esc(f.what)}</p>
      <p><strong>Why it matters:</strong> ${esc(f.why)}</p>
      ${f.fix ? `<p><strong>Fix:</strong> ${esc(f.fix)}</p>` : ""}
      ${f.snippet ? `<div class="snippet"><button class="copy" type="button">Copy</button><code>${esc(f.snippet)}</code></div>` : ""}
    </article>`).join("");

  document.querySelectorAll(".copy").forEach(b => b.addEventListener("click", () => {
    navigator.clipboard.writeText(b.parentElement.querySelector("code").textContent);
    b.textContent = "Copied";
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

document.getElementById("export").addEventListener("click", () => {
  if (!lastResult) return;
  const blob = new Blob([JSON.stringify(lastResult, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "shieldposture-" + lastResult.domain + ".json";
  a.click();
  URL.revokeObjectURL(a.href);
});
