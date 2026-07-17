/**
 * risk_gauge.js — CyberDroidX Risk Gauge + Risk Trend Chart
 *
 * Self-contained. Depends on Chart.js being loaded before this file.
 * Replaces ONLY the visual rendering of the old #riskBox text banner.
 *
 * Public API (attached to window):
 *   initRiskGauge()            — call once after DOM ready
 *   updateRiskGauge(status)    — call with "SAFE"|"MEDIUM"|"DANGER"|"CRITICAL"
 *
 * Percent-mapping helper (additive — does NOT touch any existing risk logic):
 *   riskStatusToPercent(status) — maps the existing status string to a
 *     display-only percentage for the gauge arc:
 *       SAFE     -> 20   (low, clearly in the green band)
 *       MEDIUM   -> 50   (mid, in the amber band)
 *       DANGER   -> 85   (high, deep in the red band)
 *       CRITICAL -> 95   (near max)
 *       unknown  -> 0
 */

(function () {
    "use strict";

    // ── Color thresholds ────────────────────────────────────────────────────
    var COLOR_GREEN = "#4ade80";   // 0-33
    var COLOR_AMBER = "#fbbf24";   // 34-66
    var COLOR_RED   = "#f87171";   // 67-100
    var COLOR_TRACK = "#0f1729";   // unfilled arc - matches surrounding card bg

    // Transparent fill versions for the trend line chart area
    var BG_GREEN = "rgba(74,222,128,0.15)";
    var BG_AMBER = "rgba(251,191,36,0.15)";
    var BG_RED   = "rgba(248,113,113,0.15)";

    // Status -> display percent mapping (additive helper, isolated here).
    // This is the ONLY place a numeric percent is derived from the status string.
    // It is used solely for rendering the gauge arc. Nothing else reads it.
    function riskStatusToPercent(status) {
        switch (String(status || "").toUpperCase()) {
            case "SAFE":     return 20;
            case "MEDIUM":   return 50;
            case "DANGER":   return 85;
            case "CRITICAL": return 95;
            default:         return 0;
        }
    }
    window.riskStatusToPercent = riskStatusToPercent;

    function colorFromPercent(pct) {
        if (pct <= 33) return COLOR_GREEN;
        if (pct <= 66) return COLOR_AMBER;
        return COLOR_RED;
    }

    function bgFromPercent(pct) {
        if (pct <= 33) return BG_GREEN;
        if (pct <= 66) return BG_AMBER;
        return BG_RED;
    }

    var _gaugeChart   = null;
    var _trendChart   = null;   // risk trend line chart
    var _gaugeInitted = false;

    // Rolling window size — matches the existing bandwidth chart (15 points)
    var TREND_MAX_PTS = 15;

    // ── initRiskGauge() ─────────────────────────────────────────────────────
    // Builds gauge DOM inside #riskBox and draws the chart.
    // Safe to call multiple times (no-op after first call).
    function initRiskGauge() {
        if (_gaugeInitted) return;
        var host = document.getElementById("riskBox");
        if (!host) return;

        // Clear existing text content; keep the element in place so no
        // surrounding layout is disturbed.
        host.innerText = "";
        host.className = "";
        host.style.cssText = [
            "margin:18px auto",
            "width:320px",
            "display:flex",
            "flex-direction:column",
            "align-items:center",
            "background:transparent"
        ].join(";");

        host.innerHTML = [
            // ── Gauge arc + centre text ──
            '<div style="position:relative;width:220px;height:220px;">',
              '<canvas id="riskGaugeCanvas"',
                ' role="img"',
                ' aria-label="Risk gauge showing 20 percent - SAFE"',
                ' width="220" height="220"',
                ' style="display:block;"></canvas>',
              '<div id="riskGaugeLabel" style="',
                'position:absolute;top:50%;left:50%;',
                'transform:translate(-50%,-50%);',
                'text-align:center;pointer-events:none;">',
                '<div id="riskGaugePct" style="',
                  'font-size:46px;font-weight:900;',
                  'line-height:1;color:#4ade80;',
                  'font-family:Arial,sans-serif;">20</div>',
                '<div id="riskGaugeStatus" style="',
                  'font-size:13px;font-weight:bold;',
                  'letter-spacing:1.5px;color:#4ade80;',
                  'font-family:Arial,sans-serif;margin-top:4px;">SAFE</div>',
              '</div>',
            '</div>',
            // ── Legend ──
            '<div style="display:flex;gap:14px;margin-top:10px;',
              'font-size:11px;font-family:Arial,sans-serif;">',
              '<span style="color:#4ade80;white-space:nowrap;">',
                '<span style="display:inline-block;width:10px;height:10px;',
                  'border-radius:50%;background:#4ade80;margin-right:4px;',
                  'vertical-align:middle;"></span>0-33 Safe</span>',
              '<span style="color:#fbbf24;white-space:nowrap;">',
                '<span style="display:inline-block;width:10px;height:10px;',
                  'border-radius:50%;background:#fbbf24;margin-right:4px;',
                  'vertical-align:middle;"></span>34-66 Medium</span>',
              '<span style="color:#f87171;white-space:nowrap;">',
                '<span style="display:inline-block;width:10px;height:10px;',
                  'border-radius:50%;background:#f87171;margin-right:4px;',
                  'vertical-align:middle;"></span>67-100 Danger</span>',
            '</div>',
            // ── Risk trend line chart ──
            '<div style="width:300px;height:90px;margin-top:14px;',
              'background:#111827;border-radius:10px;padding:8px;box-sizing:border-box;">',
              '<div style="font-size:10px;color:#64748b;margin-bottom:4px;',
                'font-family:Arial,sans-serif;letter-spacing:0.5px;">RISK TREND</div>',
              '<canvas id="riskTrendCanvas" width="284" height="60"',
                ' style="display:block;"></canvas>',
            '</div>'
        ].join("");

        // ── Gauge doughnut chart ────────────────────────────────────────────
        var gctx = document.getElementById("riskGaugeCanvas").getContext("2d");
        _gaugeChart = new Chart(gctx, {
            type: "doughnut",
            data: {
                datasets: [{
                    // FIX: initialise as a mutable array so index-level
                    // mutation in updateRiskGauge() updates the live dataset
                    // reference Chart.js holds — array reassignment loses it.
                    data:            [20, 80],
                    backgroundColor: [COLOR_GREEN, COLOR_TRACK],
                    borderWidth:     0,
                    borderRadius:    6
                }]
            },
            options: {
                responsive:          false,
                animation:           { duration: 500, easing: "easeInOutQuart" },
                cutout:              "78%",
                // 270-degree sweep: start at 135 degrees (bottom-left), clockwise
                rotation:            135,
                circumference:       270,
                plugins: {
                    legend:  { display: false },
                    tooltip: { enabled: false }
                }
            }
        });

        // ── Risk trend line chart ───────────────────────────────────────────
        // trend chart was missing entirely; created here and updated in
        // updateRiskGauge() following the same rolling-window pattern as
        // the existing bandwidth chart (max TREND_MAX_PTS points).
        var tctx = document.getElementById("riskTrendCanvas").getContext("2d");
        _trendChart = new Chart(tctx, {
            type: "line",
            data: {
                labels:   [],
                datasets: [{
                    label:           "Risk %",
                    data:            [],
                    borderColor:     COLOR_GREEN,
                    backgroundColor: BG_GREEN,
                    borderWidth:     2,
                    tension:         0.35,
                    pointRadius:     2,
                    fill:            true
                }]
            },
            options: {
                responsive:          false,
                maintainAspectRatio: false,
                animation:           { duration: 300 },
                plugins: { legend: { display: false }, tooltip: { enabled: false } },
                scales: {
                    x: { display: false },
                    y: {
                        display:    true,
                        min:        0,
                        max:        100,
                        ticks: {
                            color:      "#475569",
                            font:       { size: 9 },
                            maxTicksLimit: 3,
                            callback: function(v) { return v + "%"; }
                        },
                        grid: { color: "#1e293b" }
                    }
                }
            }
        });

        _gaugeInitted = true;
    }
    window.initRiskGauge = initRiskGauge;

    // ── updateRiskGauge(statusStr) ──────────────────────────────────────────
    // Accepts the same status string the rest of the app already uses.
    // Called by updateRisk() in script.js on every poll cycle — no new
    // polling or data-fetching logic is added here.
    function updateRiskGauge(status) {
        status = String(status || "SAFE").toUpperCase();
        if (!_gaugeInitted) initRiskGauge();
        if (!_gaugeChart)   return;

        var pct   = riskStatusToPercent(status);
        var color = colorFromPercent(pct);
        var bg    = bgFromPercent(pct);

        // FIX: was replacing the array reference (= [pct, 100-pct]) which
        // Chart.js 3.x ignores — now mutating the live array at index level
        // so chart.update() sees the change and re-renders the arc and color.
        _gaugeChart.data.datasets[0].data[0]            = pct;
        _gaugeChart.data.datasets[0].data[1]            = 100 - pct;
        _gaugeChart.data.datasets[0].backgroundColor[0] = color;
        _gaugeChart.data.datasets[0].backgroundColor[1] = COLOR_TRACK;
        _gaugeChart.update();

        // Update centre text + ARIA label
        var pctEl    = document.getElementById("riskGaugePct");
        var statusEl = document.getElementById("riskGaugeStatus");
        if (pctEl)    { pctEl.innerText    = pct;    pctEl.style.color    = color; }
        if (statusEl) { statusEl.innerText = status; statusEl.style.color = color; }

        var canvas = document.getElementById("riskGaugeCanvas");
        if (canvas) {
            canvas.setAttribute(
                "aria-label",
                "Risk gauge showing " + pct + " percent - " + status
            );
        }

        // Trend chart: append new timestamped point, mirror rolling-window
        // pattern of the existing bandwidth chart (shift oldest when > max).
        if (_trendChart) {
            _trendChart.data.labels.push(new Date().toLocaleTimeString());
            _trendChart.data.datasets[0].data.push(pct);
            // Color follows the current risk level on every update
            _trendChart.data.datasets[0].borderColor     = color;
            _trendChart.data.datasets[0].backgroundColor = bg;
            if (_trendChart.data.labels.length > TREND_MAX_PTS) {
                _trendChart.data.labels.shift();
                _trendChart.data.datasets[0].data.shift();
            }
            _trendChart.update();
        }
    }
    window.updateRiskGauge = updateRiskGauge;

}());
