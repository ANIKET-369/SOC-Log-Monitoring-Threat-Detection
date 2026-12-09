/* main.js - small helpers used on every page */
(function () {
  "use strict";

  // Clickable table rows (ignore clicks on buttons, links, forms)
  document.querySelectorAll("tr.clickable").forEach(function (row) {
    row.addEventListener("click", function (ev) {
      if (ev.target.closest("a, button, form, select, input")) return;
      window.location.href = row.dataset.href;
    });
  });

  // Confirm dialogs for destructive forms
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (ev) {
      if (!window.confirm(form.dataset.confirm)) ev.preventDefault();
    });
  });

  // Live clock in the top bar
  var clock = document.getElementById("clock");
  if (clock) {
    var offset = Date.now() - new Date(clock.dataset.start).getTime();
    var fmt = new Intl.DateTimeFormat("en-GB", {
      day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit"
    });
    setInterval(function () { clock.textContent = fmt.format(new Date(Date.now() - offset)); }, 30000);
  }

  // Auto-dismiss info/success flashes after 7 seconds
  document.querySelectorAll(".soc-flash.alert-success, .soc-flash.alert-info").forEach(function (el) {
    setTimeout(function () {
      if (window.bootstrap) bootstrap.Alert.getOrCreateInstance(el).close();
    }, 7000);
  });

  // Upload page: drag & drop, file validation
  var input = document.getElementById("logfile");
  if (input) {
    var zone = document.getElementById("dropzone");
    var title = document.getElementById("dropTitle");
    var form = document.getElementById("uploadForm");
    var MAX = 5 * 1024 * 1024;
    var original = title.textContent;

    function validate(file) {
      if (!file) return "";
      if (!/\.(log|txt)$/i.test(file.name)) return "Only .log and .txt files are accepted.";
      if (file.size > MAX) return "That file is larger than 5 MB.";
      if (file.size === 0) return "That file is empty.";
      return "";
    }
    function show() {
      var f = input.files[0];
      var err = validate(f);
      zone.classList.toggle("has-error", !!err);
      zone.classList.toggle("has-file", !!f && !err);
      title.textContent = err || (f ? f.name + " (" + Math.ceil(f.size / 1024) + " KB)" : original);
      if (err) input.value = "";
    }
    input.addEventListener("change", show);
    ["dragenter", "dragover"].forEach(function (n) {
      zone.addEventListener(n, function (e) { e.preventDefault(); zone.classList.add("drag"); });
    });
    ["dragleave", "drop"].forEach(function (n) {
      zone.addEventListener(n, function (e) { e.preventDefault(); zone.classList.remove("drag"); });
    });
    zone.addEventListener("drop", function (e) {
      if (e.dataTransfer.files.length) { input.files = e.dataTransfer.files; show(); }
    });
    document.getElementById("clearFileBtn").addEventListener("click", function () {
      input.value = ""; show();
    });
    form.addEventListener("submit", function (e) {
      if (!input.files.length) { e.preventDefault(); title.textContent = "Choose a log file first."; zone.classList.add("has-error"); return; }
      var btn = document.getElementById("analyzeBtn");
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> Analyzing...';
    });
  }
})();
