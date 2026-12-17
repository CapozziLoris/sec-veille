/* Filtre, recherche et tri du tableau des détections. Facultatif : sans JavaScript, le tableau reste lisible. */
(function () {
  "use strict";
  var table = document.getElementById("det-table");
  var form = document.getElementById("det-filters");
  if (!table || !form) { return; }
  form.hidden = false;
  form.addEventListener("submit", function (e) { e.preventDefault(); });

  var body = table.tBodies[0];
  var rows = Array.prototype.slice.call(body.rows);
  var fields = {
    q: document.getElementById("f-q"),
    priority: document.getElementById("f-priority"),
    site: document.getElementById("f-site"),
    zone: document.getElementById("f-zone"),
    context: document.getElementById("f-context"),
    status: document.getElementById("f-status"),
    actor: document.getElementById("f-actor")
  };
  var count = document.getElementById("f-count");

  function words(value) { return value ? value.split(" ") : []; }

  function apply() {
    var q = fields.q.value.trim().toLowerCase();
    var shown = 0;
    rows.forEach(function (tr) {
      var d = tr.dataset;
      var ok = true;
      if (q && (d.search || "").indexOf(q) === -1) { ok = false; }
      if (ok && fields.priority.value && d.priority !== fields.priority.value) { ok = false; }
      if (ok && fields.site.value && d.site !== fields.site.value) { ok = false; }
      if (ok && fields.zone.value && words(d.zones).indexOf(fields.zone.value) === -1) { ok = false; }
      if (ok && fields.context.value && d.context !== fields.context.value) { ok = false; }
      if (ok && fields.status.value) {
        if (fields.status.value === "unresolved") { ok = d.resolved === "0"; }
        else { ok = d.status === fields.status.value; }
      }
      if (ok && fields.actor.value && words(d.actors).indexOf(fields.actor.value) === -1) { ok = false; }
      tr.hidden = !ok;
      if (ok) { shown += 1; }
    });
    count.textContent = shown + " détection(s) affichée(s) sur " + rows.length + ".";
  }

  // Préremplissage depuis l'adresse (ex. detections.html?priority=critique).
  var params = new URLSearchParams(window.location.search);
  Object.keys(fields).forEach(function (k) {
    var v = params.get(k);
    if (v !== null) { fields[k].value = v; }
    fields[k].addEventListener(k === "q" ? "input" : "change", apply);
  });
  document.getElementById("f-reset").addEventListener("click", function () {
    Object.keys(fields).forEach(function (k) { fields[k].value = ""; });
    apply();
    fields.q.focus();
  });

  // Tri : chaque titre de colonne devient un bouton.
  var heads = Array.prototype.slice.call(table.tHead.rows[0].cells);
  function cellValue(tr, i, kind) {
    var c = tr.cells[i];
    var v = c.getAttribute("data-sort");
    if (v === null) { v = c.textContent.trim().toLowerCase(); }
    return kind === "text" ? v : parseFloat(v);
  }
  heads.forEach(function (th, i) {
    var label = th.textContent;
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "sort";
    btn.textContent = label;
    th.textContent = "";
    th.appendChild(btn);
    btn.addEventListener("click", function () {
      var dir = th.getAttribute("aria-sort") === "ascending" ? "descending" : "ascending";
      heads.forEach(function (h) { h.removeAttribute("aria-sort"); });
      th.setAttribute("aria-sort", dir);
      var kind = th.getAttribute("data-sort-key") === "text" ? "text" : "num";
      var factor = dir === "ascending" ? 1 : -1;
      rows.sort(function (a, b) {
        var x = cellValue(a, i, kind), y = cellValue(b, i, kind);
        if (x < y) { return -1 * factor; }
        if (x > y) { return 1 * factor; }
        return 0;
      });
      rows.forEach(function (tr) { body.appendChild(tr); });
    });
  });

  apply();
})();
