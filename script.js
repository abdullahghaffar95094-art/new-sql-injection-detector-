const MAX_LEN = 4096;
let validateTimer = null;
let lastScanData = null;
let lastScanUrl = "";

function $(id) {
    return document.getElementById(id);
}

function setHealthBadge(el, data) {
    if (!data) return;
    el.textContent = data.ml_loaded ? "ML model: on" : "ML model: off (patterns only)";
    el.classList.toggle("health-on", !!data.ml_loaded);
    el.classList.toggle("health-off", !data.ml_loaded);
}

async function loadHealth() {
    const el = $("healthBadge");
    try {
        const r = await fetch("/api/health");
        const data = await r.json();
        setHealthBadge(el, data);
    } catch {
        el.textContent = "Status: offline";
        el.classList.add("health-off");
    }
}

function animateWidth(el, pct) {
    if (!el) return;
    requestAnimationFrame(() => {
        el.style.width = `${Math.min(100, Math.max(0, Number(pct) || 0))}%`;
    });
}

function updateProjectHealthMeters(s) {
    const note = $("projectRiskNote");
    const rl = $("projectRiskLevel");
    const sl = $("projectSafetyLevel");
    const rp = $("projectRiskPct");
    const sp = $("projectSafetyPct");
    const rb = $("projectRiskBar");
    const sb = $("projectSafetyBar");
    if (!note) return;

    if (!s || s.total_scans === 0 || s.project_risk_index == null) {
        note.textContent = (s && s.project_risk_note) || "Run scans to see historical risk vs safety.";
        if (rl) rl.textContent = s?.project_risk_level || "—";
        if (sl) sl.textContent = s?.project_safety_level || "—";
        if (rp) rp.textContent = "—";
        if (sp) sp.textContent = "—";
        animateWidth(rb, 0);
        animateWidth(sb, 0);
        return;
    }

    note.textContent = s.project_risk_note || "";
    if (rl) rl.textContent = s.project_risk_level || "—";
    if (sl) sl.textContent = s.project_safety_level || "—";
    if (rp) rp.textContent = String(s.project_risk_index);
    if (sp) sp.textContent = String(s.project_safety_index);
    animateWidth(rb, s.project_risk_index);
    animateWidth(sb, s.project_safety_index);
}

async function loadStats() {
    try {
        const r = await fetch("/api/stats");
        const s = await r.json();
        if (s.error) return;
        $("statTotal").textContent = s.total_scans;
        $("statVuln").textContent = s.vulnerable_count;
        $("statSafe").textContent = s.safe_count;
        updateProjectHealthMeters(s);
    } catch { /* ignore */ }
}

function updateCharCount() {
    const input = $("urlInput");
    const n = input.value.length;
    const wrap = $("inputWrap");
    wrap.classList.remove("input-invalid", "input-valid");
    if (n >= MAX_LEN) wrap.classList.add("input-invalid");
}

async function validateRemote() {
    const url = $("urlInput").value;
    const errEl = $("validationError");
    const warnEl = $("validationWarn");
    errEl.hidden = true;
    warnEl.hidden = true;

    try {
        const res = await fetch("/api/validate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url }),
        });
        const data = await res.json();
        const wrap = $("inputWrap");
        wrap.classList.remove("input-invalid", "input-valid");

        if (!data.valid) {
            errEl.textContent = data.errors.join(" ");
            errEl.hidden = false;
            wrap.classList.add("input-invalid");
            return;
        }
        wrap.classList.add("input-valid");
        if (data.warnings && data.warnings.length) {
            warnEl.textContent = data.warnings.join(" ");
            warnEl.hidden = false;
        }
    } catch {
        /* silent — user can still submit */
    }
}

function scheduleValidate() {
    clearTimeout(validateTimer);
    validateTimer = setTimeout(validateRemote, 320);
}

function renderResult(data) {
    const box = $("resultBox");
    // Force animation restart by stripping and re-adding the box
    box.style.animation = "none";
    box.innerHTML = "";
    box.classList.remove("result-safe", "result-vuln", "result-error");
    void box.offsetWidth; // trigger reflow so CSS animations restart fresh

    if (!data.ok) {
        box.classList.add("result-error");
        const errors = data.errors || [];
        const causes = data.error_causes || [];
        box.innerHTML = `
            <div class="result-title">Could not analyze input</div>
            <p class="result-sub">Fix the validation issues below and retry.</p>
            <div class="scan-risk-panel scan-risk-panel--muted">
                <span class="result-section-title">Risk &amp; safety</span>
                <p class="risk-summary-text">Not assessed — the scanner did not run because validation failed.</p>
            </div>
            <div class="result-section">
                <span class="result-section-title">Errors</span>
                <ul class="indicator-list">${errors.map((e) => `<li>${escapeHtml(e)}</li>`).join("")}</ul>
            </div>
            ${
                causes.length
                    ? `<div class="result-section cause-panel">
                        <span class="result-section-title">Cause</span>
                        <ul class="cause-list">${causes.map((c) => `<li>${escapeHtml(c)}</li>`).join("")}</ul>
                    </div>`
                    : ""
            }
        `;
        return;
    }

    const vuln = data.vulnerable;
    box.classList.add(vuln ? "result-vuln" : "result-safe");
    const title = vuln
        ? "Flagged — possible SQL injection patterns"
        : "No strong SQLi signals detected";
    const sub = vuln
        ? "Review indicators below. This is heuristic, not proof of exploitable vulnerability."
        : "Still use parameterized queries and least privilege in production.";

    const indicators = (data.indicators || []).map((t) => `<li>${escapeHtml(t)}</li>`).join("");
    const indHtml = indicators
        ? `<div class="result-section"><span class="result-section-title">Indicators</span><ul class="indicator-list">${indicators}</ul></div>`
        : `<div class="result-section muted">No specific indicator lines (clean or model-only negative).</div>`;
    const causeDetails = (data.indicator_details || []).map(
        (d) =>
            `<li><strong>${escapeHtml(d.label || "Signal")}:</strong> ${escapeHtml(
                d.cause || "Suspicious behavior matched."
            )} <span class="cause-tag">${escapeHtml(d.category || "general")}</span>` +
            (d.pattern ? `<br><code style="font-size: 0.85em; color: #dc2626; background: #fee2e2; padding: 2px 4px; border-radius: 3px; display: inline-block; margin-top: 4px; word-break: break-all;">Pattern: ${escapeHtml(d.pattern)}</code>` : '') +
            `</li>`
    );
    const causesHtml = causeDetails.length
        ? `<div class="result-section cause-panel">
            <span class="result-section-title">Why this was flagged</span>
            <ul class="cause-list">${causeDetails.join("")}</ul>
        </div>`
        : "";
    const warningHtml =
        data.warnings && data.warnings.length
            ? `<div class="result-section warning-panel">
                <span class="result-section-title">Warnings</span>
                <ul class="cause-list">${data.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("")}</ul>
            </div>`
            : "";

    const riskSummary = escapeHtml(data.risk_summary || "");
    const irl = escapeHtml(data.input_risk_level || "—");
    const isl = escapeHtml(data.input_safety_level || "—");
    const hasScores = Number.isFinite(data.input_risk_index) && Number.isFinite(data.input_safety_index);
    const irn = hasScores ? data.input_risk_index : null;
    const isn = hasScores ? data.input_safety_index : null;
    const scoreNote = hasScores
        ? ""
        : `<p class="risk-summary-text">Connect to the latest server version to see numeric risk scores.</p>`;

    box.innerHTML = `
        <div class="result-title">${title}</div>
        <p class="result-sub">${sub}</p>
        <div class="scan-risk-panel">
            <span class="result-section-title">This input — risk &amp; safety</span>
            <p class="risk-summary-text">${riskSummary}</p>
            ${scoreNote}
            <div class="meter-grid meter-grid--compact">
                <div class="meter-block">
                    <div class="meter-label-row">
                        <span>Input risk</span>
                        <span class="meter-level">${irl}</span>
                    </div>
                    <div class="meter-track">
                        <div class="meter-fill meter-fill--risk" id="scanRiskBar" style="width: 0%"></div>
                    </div>
                    <div class="meter-foot">Score <strong>${hasScores ? irn : "—"}</strong> / 100</div>
                </div>
                <div class="meter-block">
                    <div class="meter-label-row">
                        <span>Input safety</span>
                        <span class="meter-level meter-level--safe">${isl}</span>
                    </div>
                    <div class="meter-track">
                        <div class="meter-fill meter-fill--safe" id="scanSafetyBar" style="width: 0%"></div>
                    </div>
                    <div class="meter-foot">Score <strong>${hasScores ? isn : "—"}</strong> / 100</div>
                </div>
            </div>
        </div>
        <div class="result-meta">
            <span class="pill">Engine: <strong>${escapeHtml(data.engine || "—")}</strong></span>
            <span class="pill">Mode: <strong>${escapeHtml(data.mode || "—")}</strong></span>
            <span class="pill">Result: <strong>${vuln ? "Flagged" : "Clean"}</strong></span>
        </div>
        ${indHtml}
        ${causesHtml}
        ${warningHtml}
        <div class="result-section" style="margin-top: 20px; text-align: right;">
            <button type="button" class="btn btn-secondary" onclick="generatePDFReport()" style="display: inline-flex; align-items: center; justify-content: center; background: #4f46e5; color: white; border: none; padding: 10px 16px; border-radius: 6px; font-weight: 600; cursor: pointer; font-size: 14px; gap: 8px;">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
                    <polyline points="7 10 12 15 17 10"></polyline>
                    <line x1="12" y1="15" x2="12" y2="3"></line>
                </svg>
                Download PDF Report
            </button>
        </div>
    `;

    if (hasScores) {
        requestAnimationFrame(() => {
            animateWidth($("scanRiskBar"), irn);
            animateWidth($("scanSafetyBar"), isn);
        });
    }
}

function escapeHtml(s) {
    const d = document.createElement("div");
    d.textContent = s;
    return d.innerHTML;
}

function generatePDFReport() {
    if (!lastScanData || !window.html2pdf) return;
    const data = lastScanData;
    const d = new Date();
    
    $("pdfDate").textContent = d.toLocaleString();
    $("pdfReportId").textContent = "REP-" + Date.now().toString().slice(-6);
    $("pdfMode").textContent = (data.mode || "Hybrid").toUpperCase();
    $("pdfEngine").textContent = (data.engine || "Hybrid").toUpperCase();
    
    $("pdfTarget").textContent = lastScanUrl;
    
    const isVuln = data.vulnerable;
    $("pdfStatus").textContent = isVuln ? "FLAGGED" : "SAFE";
    $("pdfStatusCard").className = "pdf-risk-card " + (isVuln ? "pdf-status-vuln" : "pdf-status-safe");
    
    $("pdfScore").textContent = (data.input_risk_index != null) ? data.input_risk_index + " / 100" : "N/A";
    $("pdfScoreCard").className = "pdf-risk-card " + (isVuln ? "pdf-status-vuln" : "pdf-status-safe");
    
    $("pdfRiskText").textContent = data.risk_summary || "";
    
    const tBody = $("pdfFindingsBody");
    tBody.innerHTML = "";
    
    if (data.indicator_details && data.indicator_details.length > 0) {
        data.indicator_details.forEach(ind => {
            const tr = document.createElement("tr");
            tr.innerHTML = `
                <td><span class="pdf-tag">${escapeHtml(ind.category || "General")}</span></td>
                <td>
                    <strong>${escapeHtml(ind.label || "Signal")}</strong>
                    ${ind.pattern ? `<br><code style="font-size: 11px; color: #dc2626; background: #fee2e2; padding: 2px 4px; border-radius: 3px; display: inline-block; margin-top: 4px; word-break: break-all;">${escapeHtml(ind.pattern)}</code>` : ''}
                </td>
                <td>${escapeHtml(ind.cause || "Suspicious behavior matched.")}</td>
            `;
            tBody.appendChild(tr);
        });
    } else if (data.indicators && data.indicators.length > 0) {
        data.indicators.forEach(ind => {
            const tr = document.createElement("tr");
            tr.innerHTML = `
                <td><span class="pdf-tag">General</span></td>
                <td><strong>${escapeHtml(ind)}</strong></td>
                <td>Matched heuristic indicator.</td>
            `;
            tBody.appendChild(tr);
        });
    } else {
        const tr = document.createElement("tr");
        tr.innerHTML = `<td colspan="3" style="text-align: center; color: #6b7280;">No malicious indicators found.</td>`;
        tBody.appendChild(tr);
    }
    
    const recsList = $("pdfRecsList");
    recsList.innerHTML = "";
    const recs = [];
    if (isVuln) {
        recs.push("Review the flagged input for potential SQL injection vulnerabilities.");
        recs.push("Ensure all database queries use parameterized statements (Prepared Statements) instead of string concatenation.");
        recs.push("Implement proper input validation and sanitization on the server side.");
        recs.push("Consider deploying a Web Application Firewall (WAF) to block malicious requests.");
    } else {
        recs.push("Continue using parameterized queries for all database operations.");
        recs.push("Maintain least privilege access for database users.");
    }
    
    recs.forEach(r => {
        const li = document.createElement("li");
        li.textContent = r;
        recsList.appendChild(li);
    });
    
    const element = $("pdfReportTemplate");
    const opt = {
        margin:       [0.5, 0.5, 0.5, 0.5],
        filename:     'sqli-guard-report.pdf',
        image:        { type: 'jpeg', quality: 0.98 },
        html2canvas:  { scale: 2, useCORS: true, scrollY: 0 },
        jsPDF:        { unit: 'in', format: 'a4', orientation: 'portrait' }
    };
    
    const container = $("pdfReportContainer");
    // Show the container but position it exactly 1 viewport below the screen 
    // so it is fully rendered by the browser (avoiding blank capture) 
    // but completely invisible to the user.
    container.style.display = "block";
    container.style.position = "fixed";
    container.style.top = "100vh";
    container.style.left = "0";
    
    html2pdf().set(opt).from(element).save().then(() => {
        container.style.display = "none";
        container.style.position = "static";
    });
}

function getScanMode() {
    const r = document.querySelector('input[name="scanMode"]:checked');
    return r ? r.value : "model";
}

function setLoading(loading) {
    const btn = $("scanBtn");
    const text = btn.querySelector(".btn-text");
    const loader = btn.querySelector(".btn-loader");
    btn.disabled = loading;
    text.hidden = loading;
    loader.hidden = !loading;
    // Emit animation hook events
    document.dispatchEvent(new CustomEvent(loading ? "sqli:scanstart" : "sqli:scancomplete"));
}

window.addEventListener("DOMContentLoaded", () => {
    loadHealth();
    loadStats();
    updateCharCount();

    document.querySelectorAll(".section-reveal").forEach((el) => {
        const io = new IntersectionObserver(
            (entries, obs) => {
                entries.forEach((e) => {
                    if (e.isIntersecting) {
                        e.target.classList.add("is-visible");
                        obs.unobserve(e.target);
                    }
                });
            },
            { threshold: 0.08 }
        );
        io.observe(el);
    });

    const cards = document.querySelectorAll(".card");
    const observer = new IntersectionObserver(
        (entries) => {
            entries.forEach((entry) => {
                if (entry.isIntersecting) entry.target.classList.add("show");
            });
        },
        { threshold: 0.12 }
    );
    cards.forEach((card) => observer.observe(card));

    $("urlInput").addEventListener("input", () => {
        updateCharCount();
        scheduleValidate();
    });
    $("urlInput").addEventListener("blur", validateRemote);

    $("clearBtn").addEventListener("click", () => {
        $("urlInput").value = "";
        $("resultBox").innerHTML = "";
        $("resultBox").classList.remove("result-safe", "result-vuln", "result-error");
        $("validationError").hidden = true;
        $("validationWarn").hidden = true;
        $("inputWrap").classList.remove("input-invalid", "input-valid");
        updateCharCount();
    });

    $("scanBtn").addEventListener("click", async () => {
        const box = $("resultBox");
        box.innerHTML = "";
        box.classList.remove("result-safe", "result-vuln", "result-error");
        await validateRemote();
        if (!$("validationError").hidden) return;

        const url = $("urlInput").value;
        setLoading(true);
        box.innerHTML = "<p class=\"result-pending\">Analyzing…</p>";

        try {
            const res = await fetch("/scan", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url, mode: getScanMode() }),
            });
            const data = await res.json();
            if (!res.ok) {
                renderResult({
                    ok: false,
                    errors: data.errors || [data.error || "Request failed."],
                    error_causes: data.error_causes || [],
                });
            } else {
                lastScanData = data;
                lastScanUrl = url;
                renderResult(data);
                loadStats();
                // Auto-scroll to results
                setTimeout(() => {
                    $("resultBox").scrollIntoView({ 
                        behavior: 'smooth', 
                        block: 'start' 
                    });
                }, 100);
            }
        } catch {
            renderResult({ ok: false, errors: ["Network error — is the server running?"] });
        } finally {
            setLoading(false);
        }
    });

    const navToggle = $("navToggle");
    const navLinks = $("navLinks");
    navToggle.addEventListener("click", () => {
        navLinks.classList.toggle("open");
        navToggle.classList.toggle("open");
    });
    navLinks.querySelectorAll("a").forEach((a) => {
        a.addEventListener("click", () => {
            navLinks.classList.remove("open");
            navToggle.classList.remove("open");
        });
    });
});
