/**
 * risk_gauge.js — CyberDroidX Risk Gauge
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

    // Color thresholds (match spec exactly)
    var COLOR_GREEN = "#4ade80";   // 0-33
    var COLOR_AMBER = "#fbbf24";   // 34-66
    var COLOR_RED   = "#f87171";   // 67-100
    var COLOR_TRACK = "#0f1729";   // unfilled arc - matches surrounding card bg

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

    var _gaugeChart   = null;
    var _gaugeInitted = false;

    // initRiskGauge() - builds gauge DOM inside #riskBox and draws the chart.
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
            "width:260px",
            "display:flex",
            "flex-direction:column",
            "align-items:center",
            "background:transparent"
        ].join(";");

        host.innerHTML = [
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
            '</div>'
        ].join("");

        var ctx = document.getElementById("riskGaugeCanvas").getContext("2d");
        _gaugeChart = new Chart(ctx, {
            type: "doughnut",
            data: {
                datasets: [{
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
                // 270 degree sweep: start at 135 degrees (bottom-left), clockwise
                rotation:            135,
                circumference:       270,
                plugins: {
                    legend:  { display: false },
                    tooltip: { enabled: false }
                }
            }
        });

        _gaugeInitted = true;
    }
    window.initRiskGauge = initRiskGauge;

    // updateRiskGauge(statusStr) - accepts the same status string the rest of
    // the app already uses. Re-renders arc, centre text, and ARIA label.
    function updateRiskGauge(status) {
        status = String(status || "SAFE").toUpperCase();
        if (!_gaugeInitted) initRiskGauge();
        if (!_gaugeChart)   return;

        var pct   = riskStatusToPercent(status);
        var color = colorFromPercent(pct);

        _gaugeChart.data.datasets[0].data            = [pct, 100 - pct];
        _gaugeChart.data.datasets[0].backgroundColor = [color, COLOR_TRACK];
        _gaugeChart.update();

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
    }
    window.updateRiskGauge = updateRiskGauge;

}());
