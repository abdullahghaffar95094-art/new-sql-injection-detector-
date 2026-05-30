function $(id) {
    return document.getElementById(id);
}

function animateWidth(el, pct) {
    if (!el) return;
    requestAnimationFrame(() => {
        el.style.width = `${Math.min(100, Math.max(0, Number(pct) || 0))}%`;
    });
}

async function loadProjectMeters() {
    try {
        const r = await fetch("/api/stats");
        const s = await r.json();
        if (s.error) return;

        const note = $("historyRiskNote");
        const rl = $("historyRiskLevel");
        const sl = $("historySafetyLevel");
        const rp = $("historyRiskPct");
        const sp = $("historySafetyPct");
        const rb = $("historyRiskBar");
        const sb = $("historySafetyBar");

        if (s.total_scans === 0 || s.project_risk_index == null) {
            if (note) note.textContent = s.project_risk_note || "No scans yet.";
            if (rl) rl.textContent = "—";
            if (sl) sl.textContent = "—";
            if (rp) rp.textContent = "—";
            if (sp) sp.textContent = "—";
            animateWidth(rb, 0);
            animateWidth(sb, 0);
            return;
        }

        if (note) note.textContent = s.project_risk_note || "";
        if (rl) rl.textContent = s.project_risk_level || "—";
        if (sl) sl.textContent = s.project_safety_level || "—";
        if (rp) rp.textContent = String(s.project_risk_index);
        if (sp) sp.textContent = String(s.project_safety_index);
        animateWidth(rb, s.project_risk_index);
        animateWidth(sb, s.project_safety_index);
    } catch {
        /* ignore */
    }
}

function staggerTableRows() {
    const rows = document.querySelectorAll(".data-table tbody tr");
    rows.forEach((row, i) => {
        row.style.animationDelay = `${0.06 * i}s`;
        row.classList.add("table-row-enter");
    });
}

window.addEventListener("DOMContentLoaded", () => {
    loadProjectMeters();
    staggerTableRows();

    const navToggle = $("navToggle");
    const navLinks = $("navLinks");
    if (navToggle && navLinks) {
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
    }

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
});
