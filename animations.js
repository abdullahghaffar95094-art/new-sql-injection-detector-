/**
 * animations.js
 * Premium UI animations — particles, progress bar, ripple, result reveal.
 * Does NOT touch any existing scan / PDF / history logic in script.js.
 */

/* =====================================================================
   1. FLOATING BACKGROUND PARTICLES
   ===================================================================== */
(function initParticles() {
    const canvas = document.getElementById("particleCanvas");
    if (!canvas) return;

    const ctx = canvas.getContext("2d");

    // Resize canvas to fill viewport
    function resize() {
        canvas.width  = window.innerWidth;
        canvas.height = window.innerHeight;
    }
    resize();
    window.addEventListener("resize", resize, { passive: true });

    // Colour palette — subtle teal / blue / purple dots
    const COLOURS = [
        "rgba(0,245,212,",    // accent teal
        "rgba(126,200,255,",  // sky blue
        "rgba(167,139,250,",  // soft purple
        "rgba(94,228,163,",   // safe green
    ];

    const PARTICLE_COUNT = 55;
    const particles = [];

    function rand(min, max) {
        return Math.random() * (max - min) + min;
    }

    function createParticle() {
        const colour = COLOURS[Math.floor(Math.random() * COLOURS.length)];
        return {
            x:      rand(0, canvas.width),
            y:      rand(0, canvas.height),
            r:      rand(0.8, 2.4),
            speedX: rand(-0.18, 0.18),
            speedY: rand(-0.22, -0.05),   // mostly float upward
            alpha:  rand(0.15, 0.55),
            colour,
            pulse:  rand(0, Math.PI * 2),  // phase offset for opacity pulse
        };
    }

    for (let i = 0; i < PARTICLE_COUNT; i++) {
        particles.push(createParticle());
    }

    let raf;
    function draw() {
        ctx.clearRect(0, 0, canvas.width, canvas.height);

        const t = performance.now() / 1000;

        particles.forEach((p) => {
            // Gentle opacity pulse
            const a = p.alpha * (0.7 + 0.3 * Math.sin(t * 0.8 + p.pulse));

            ctx.beginPath();
            ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
            ctx.fillStyle = p.colour + a + ")";
            ctx.fill();

            // Optional soft glow for larger particles
            if (p.r > 1.8) {
                const grd = ctx.createRadialGradient(p.x, p.y, 0, p.x, p.y, p.r * 4);
                grd.addColorStop(0, p.colour + (a * 0.3) + ")");
                grd.addColorStop(1, p.colour + "0)");
                ctx.beginPath();
                ctx.arc(p.x, p.y, p.r * 4, 0, Math.PI * 2);
                ctx.fillStyle = grd;
                ctx.fill();
            }

            // Move
            p.x += p.speedX;
            p.y += p.speedY;

            // Wrap around edges
            if (p.y + p.r < 0)              p.y = canvas.height + p.r;
            if (p.x + p.r < 0)             p.x = canvas.width  + p.r;
            if (p.x - p.r > canvas.width)  p.x = -p.r;
        });

        raf = requestAnimationFrame(draw);
    }

    draw();

    // Pause when tab is hidden (performance)
    document.addEventListener("visibilitychange", () => {
        if (document.hidden) {
            cancelAnimationFrame(raf);
        } else {
            draw();
        }
    });
})();


/* =====================================================================
   2. SCAN PROGRESS BAR
   Hooks into the scan button click via MutationObserver so it
   never interferes with existing script.js logic.
   ===================================================================== */
(function initProgressBar() {
    const wrap = document.getElementById("scanProgressWrap");
    const bar  = document.getElementById("scanProgressBar");
    const lbl  = document.getElementById("scanProgressLabel");
    const btn  = document.getElementById("scanBtn");
    if (!wrap || !bar || !btn) return;

    let progressTimer   = null;
    let currentProgress = 0;
    let isRunning       = false;

    const LABELS = [
        "Analyzing…",
        "Checking patterns…",
        "Running ML model…",
        "Evaluating risk…",
        "Finalizing…",
    ];
    let labelIdx = 0;
    let labelTimer = null;

    function startProgress() {
        if (isRunning) return;
        isRunning       = true;
        currentProgress = 0;
        labelIdx        = 0;

        wrap.hidden = false;
        bar.style.width = "0%";
        if (lbl) lbl.textContent = LABELS[0];

        // Simulate progress — accelerates to ~85% then stalls until done
        progressTimer = setInterval(() => {
            if (currentProgress < 40) {
                currentProgress += rand(4, 8);
            } else if (currentProgress < 70) {
                currentProgress += rand(2, 4);
            } else if (currentProgress < 85) {
                currentProgress += rand(0.5, 1.5);
            }
            // Clamp at 88% so it never finishes before the real response
            currentProgress = Math.min(currentProgress, 88);
            bar.style.width = currentProgress + "%";
        }, 220);

        // Cycle through status labels
        labelTimer = setInterval(() => {
            labelIdx = Math.min(labelIdx + 1, LABELS.length - 1);
            if (lbl) lbl.textContent = LABELS[labelIdx];
        }, 900);
    }

    function stopProgress(success) {
        if (!isRunning) return;
        clearInterval(progressTimer);
        clearInterval(labelTimer);
        isRunning = false;

        // Snap to 100%
        bar.style.transition = "width 0.25s ease";
        bar.style.width = "100%";
        if (lbl) lbl.textContent = success ? "Done ✓" : "Complete";

        setTimeout(() => {
            wrap.hidden = true;
            bar.style.width = "0%";
            bar.style.transition = "";
        }, 600);
    }

    function rand(min, max) {
        return Math.random() * (max - min) + min;
    }

    // Listen for clean custom events emitted by script.js setLoading()
    document.addEventListener("sqli:scanstart",    () => startProgress());
    document.addEventListener("sqli:scancomplete", () => {
        const success = !document.getElementById("resultBox")
            ?.classList.contains("result-error");
        stopProgress(success);
    });
})();


/* =====================================================================
   3. BUTTON RIPPLE EFFECT
   Only applied to #scanBtn (the Analyze button inside the scanner card).
   Hero buttons (.btn-primary in hero) use CSS hover only — no ripple.
   ===================================================================== */
(function initRipple() {
    // Only the scan button inside the card gets the ripple
    const scanBtn = document.getElementById("scanBtn");
    if (!scanBtn) return;

    scanBtn.addEventListener("click", function (e) {
        // Remove any leftover ripples
        this.querySelectorAll(".ripple-effect").forEach((r) => r.remove());

        const rect = this.getBoundingClientRect();
        // Keep ripple small — 60% of button height
        const size = rect.height * 0.9;
        const x    = e.clientX - rect.left - size / 2;
        const y    = e.clientY - rect.top  - size / 2;

        const ripple = document.createElement("span");
        ripple.className = "ripple-effect";
        ripple.style.cssText = `
            width: ${size}px;
            height: ${size}px;
            left: ${x}px;
            top: ${y}px;
        `;
        this.appendChild(ripple);

        ripple.addEventListener("animationend", () => ripple.remove(), { once: true });
    });
})();


/* =====================================================================
   4. RESULT BOX — ANIMATED REVEAL
   Forces a CSS animation restart each time a result is rendered so the
   glow/slide-up plays on every scan, not just the first.
   Uses a MutationObserver on #resultBox to detect content changes.
   ===================================================================== */
(function initResultReveal() {
    const box = document.getElementById("resultBox");
    if (!box) return;

    const observer = new MutationObserver(() => {
        // Skip if box has no content
        if (!box.innerHTML.trim()) return;

        // Restart CSS animations by briefly removing & re-adding classes
        const safe  = box.classList.contains("result-safe");
        const vuln  = box.classList.contains("result-vuln");
        const error = box.classList.contains("result-error");

        if (!safe && !vuln && !error) return;

        // Clone trick: force animation restart
        box.style.animation = "none";
        // eslint-disable-next-line no-unused-expressions
        box.offsetHeight; // reflow
        box.style.animation = "";

        // Scroll into view smoothly after a short delay
        setTimeout(() => {
            box.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }, 80);

        // Stagger internal elements
        staggerChildren(box);
    });

    observer.observe(box, { childList: true, subtree: false });

    function staggerChildren(parent) {
        const els = parent.querySelectorAll(
            ".result-title, .result-sub, .scan-risk-panel, .result-meta, " +
            ".result-section, .cause-panel, .warning-panel"
        );
        els.forEach((el, i) => {
            el.style.opacity  = "0";
            el.style.transform = "translateY(10px)";
            el.style.transition = `opacity 0.4s ease ${i * 0.07}s, transform 0.4s ease ${i * 0.07}s`;
            requestAnimationFrame(() => {
                requestAnimationFrame(() => {
                    el.style.opacity  = "1";
                    el.style.transform = "translateY(0)";
                });
            });
        });
    }
})();


/* =====================================================================
   5. SECTION SLIDE-UP (enhanced stagger for cards)
   ===================================================================== */
(function initCardStagger() {
    const cards = document.querySelectorAll(".card");
    if (!cards.length) return;

    // Apply staggered delay based on position within the grid
    const observer = new IntersectionObserver((entries) => {
        entries.forEach((entry) => {
            if (!entry.isIntersecting) return;
            const card  = entry.target;
            const grid  = card.closest(".feature-grid");
            if (!grid) return;
            const siblings = Array.from(grid.querySelectorAll(".card"));
            const idx      = siblings.indexOf(card);
            card.style.transitionDelay = `${idx * 0.08}s`;
            observer.unobserve(card);
        });
    }, { threshold: 0.1 });

    cards.forEach((c) => observer.observe(c));
})();


/* =====================================================================
   6. ANIMATED COUNTER for stat values
   Plays a number count-up when the stats strip becomes visible.
   ===================================================================== */
(function initCounters() {
    const strip = document.getElementById("statsStrip");
    if (!strip) return;

    function animateCounter(el, target) {
        const duration  = 900;
        const startTime = performance.now();
        const startVal  = 0;

        function step(now) {
            const elapsed  = now - startTime;
            const progress = Math.min(elapsed / duration, 1);
            // Ease out cubic
            const eased    = 1 - Math.pow(1 - progress, 3);
            el.textContent = Math.round(startVal + eased * target);
            if (progress < 1) requestAnimationFrame(step);
        }
        requestAnimationFrame(step);
    }

    // Observe the strip — once visible, grab current values and animate them
    const io = new IntersectionObserver((entries) => {
        entries.forEach((entry) => {
            if (!entry.isIntersecting) return;
            io.unobserve(entry.target);

            // Wait a tick for loadStats() in script.js to have populated values
            setTimeout(() => {
                ["statTotal", "statVuln", "statSafe"].forEach((id) => {
                    const el  = document.getElementById(id);
                    if (!el) return;
                    const val = parseInt(el.textContent, 10);
                    if (!Number.isNaN(val) && val > 0) {
                        animateCounter(el, val);
                    }
                });
            }, 400);
        });
    }, { threshold: 0.2 });

    io.observe(strip);
})();


/* =====================================================================
   7. NAVBAR — glass blur + shrink on scroll
   ===================================================================== */
(function initNavScroll() {
    const nav = document.querySelector(".navbar");
    if (!nav) return;

    let lastY = 0;

    window.addEventListener("scroll", () => {
        const y = window.scrollY;

        if (y > 40) {
            nav.style.padding = "0.65rem clamp(1rem,4vw,3rem)";
            nav.style.background = "rgba(7,10,18,0.95)";
            nav.style.boxShadow  = "0 4px 24px rgba(0,0,0,0.35)";
        } else {
            nav.style.padding = "";
            nav.style.background = "";
            nav.style.boxShadow  = "";
        }

        lastY = y;
    }, { passive: true });
})();
