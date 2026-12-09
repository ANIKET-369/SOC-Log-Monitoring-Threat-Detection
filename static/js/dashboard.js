/* dashboard.js - draws the three charts from /api/charts */
(function () {
  "use strict";

  var refresh = document.getElementById("refreshBtn");
  if (refresh) refresh.addEventListener("click", function () { window.location.reload(); });

  if (typeof Chart === "undefined") {
    document.querySelectorAll(".chart-box").forEach(function (box) {
      box.innerHTML = '<div class="empty"><p>Charts need internet access to load Chart.js.</p></div>';
    });
    return;
  }

  var css = getComputedStyle(document.documentElement);
  var C = {
    high: css.getPropertyValue("--high").trim(), medium: css.getPropertyValue("--medium").trim(),
    low: css.getPropertyValue("--low").trim(), accent: css.getPropertyValue("--accent").trim(),
    text: css.getPropertyValue("--muted").trim(), grid: "rgba(130,150,173,.15)"
  };
  Chart.defaults.color = C.text;
  Chart.defaults.font.family = "'IBM Plex Sans', system-ui, sans-serif";
  Chart.defaults.maintainAspectRatio = false;

  function placeholder(id, text) {
    var box = document.getElementById(id).parentElement;
    box.innerHTML = '<div class="empty"><p>' + text + "</p></div>";
  }

  fetch("/api/charts")
    .then(function (r) { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })
    .then(function (d) {
      // Timeline
      if (!d.timeline.labels.length) {
        placeholder("timelineChart", "No events yet.");
      } else {
        new Chart(document.getElementById("timelineChart"), {
          type: "bar",
          data: {
            labels: d.timeline.labels.map(function (l) { return l.slice(5); }),
            datasets: [
              { label: "Failed", data: d.timeline.failed, backgroundColor: C.high, borderRadius: 3 },
              { label: "Successful", data: d.timeline.success, backgroundColor: C.low, borderRadius: 3 }
            ]
          },
          options: {
            scales: {
              x: { stacked: true, grid: { display: false }, ticks: { maxRotation: 0, autoSkipPadding: 14 } },
              y: { stacked: true, beginAtZero: true, grid: { color: C.grid }, ticks: { precision: 0 } }
            },
            plugins: { legend: { position: "bottom", labels: { boxWidth: 10 } } }
          }
        });
      }

      // Severity doughnut
      var sev = d.severity, total = sev.HIGH + sev.MEDIUM + sev.LOW;
      if (!total) {
        placeholder("severityChart", "No alerts yet.");
      } else {
        new Chart(document.getElementById("severityChart"), {
          type: "doughnut",
          data: {
            labels: ["HIGH", "MEDIUM", "LOW"],
            datasets: [{ data: [sev.HIGH, sev.MEDIUM, sev.LOW], backgroundColor: [C.high, C.medium, C.low],
                         borderColor: css.getPropertyValue("--panel").trim(), borderWidth: 3 }]
          },
          options: { cutout: "64%", plugins: { legend: { position: "bottom", labels: { boxWidth: 10 } } } }
        });
      }

      // Top IPs
      if (!d.top_ips.labels.length) {
        placeholder("ipChart", "No failed logins yet.");
      } else {
        new Chart(document.getElementById("ipChart"), {
          type: "bar",
          data: { labels: d.top_ips.labels,
                  datasets: [{ data: d.top_ips.values, backgroundColor: C.accent, borderRadius: 3 }] },
          options: {
            indexAxis: "y",
            scales: { x: { beginAtZero: true, grid: { color: C.grid }, ticks: { precision: 0 } },
                      y: { grid: { display: false }, ticks: { font: { family: "'IBM Plex Mono', monospace", size: 11 } } } },
            plugins: { legend: { display: false } }
          }
        });
      }
    })
    .catch(function (err) {
      console.error(err);
      document.querySelectorAll(".chart-box").forEach(function (box) {
        box.innerHTML = '<div class="empty"><p>Could not load chart data.</p></div>';
      });
    });
})();
