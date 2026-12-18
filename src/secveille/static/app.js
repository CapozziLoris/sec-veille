/* Filtre, recherche, tri et pagination des tableaux. Facultatif : sans JavaScript, tous les tableaux restent complets et lisibles. */
(function () {
  "use strict";

  var SIZES = [25, 50, 100, 200, 0];   /* 0 = « Tout » */
  var STORE_KEY = "secveille.pageSize";

  /* ---- Logique pure (aussi exportée pour les tests sous Node) ---- */

  /* "50" -> 50 ; "all", "tout" ou "0" -> 0 (tout afficher) ; autre valeur -> null. */
  function parseSize(value) {
    if (value === null || value === undefined) { return null; }
    var s = String(value).trim().toLowerCase();
    if (s === "all" || s === "tout") { return 0; }
    if (!/^\d+$/.test(s)) { return null; }
    var n = parseInt(s, 10);
    return SIZES.indexOf(n) === -1 ? null : n;
  }

  /* Fenêtre affichée : total de lignes, taille (0 = tout), page demandée (1 ou plus, ramenée dans les bornes).
     start et end sont des indices de ligne, end exclu. */
  function pageWindow(total, size, page) {
    var pages = size > 0 ? Math.max(1, Math.ceil(total / size)) : 1;
    var p = parseInt(page, 10);
    if (!(p >= 1)) { p = 1; }
    if (p > pages) { p = pages; }
    var start = size > 0 ? (p - 1) * size : 0;
    var end = size > 0 ? Math.min(total, start + size) : total;
    return { page: p, pages: pages, start: start, end: end };
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { parseSize: parseSize, pageWindow: pageWindow, SIZES: SIZES };
  }
  if (typeof document === "undefined") { return; }

  /* ---- Filtres propres à chaque tableau (les ids des champs sont préfixe + clé) ---- */

  function words(value) { return value ? value.split(" ") : []; }

  var FILTERS = {
    "det-table": {
      form: "det-filters", prefix: "f-", noun: "détection(s)", sort: true,
      keys: ["q", "priority", "site", "zone", "context", "status", "actor"],
      match: function (d, v) {
        if (v.q && (d.search || "").indexOf(v.q) === -1) { return false; }
        if (v.priority && d.priority !== v.priority) { return false; }
        if (v.site && d.site !== v.site) { return false; }
        if (v.zone && words(d.zones).indexOf(v.zone) === -1) { return false; }
        if (v.context && d.context !== v.context) { return false; }
        if (v.status) {
          if (v.status === "unresolved") { if (d.resolved !== "0") { return false; } }
          else if (d.status !== v.status) { return false; }
        }
        if (v.actor && words(d.actors).indexOf(v.actor) === -1) { return false; }
        return true;
      }
    },
    "assets-table": {
      form: "assets-filters", prefix: "a-", noun: "équipement(s)", sort: false,
      keys: ["q", "site", "context"],
      match: function (d, v) {
        if (v.q && (d.search || "").indexOf(v.q) === -1) { return false; }
        if (v.site && d.site !== v.site) { return false; }
        if (v.context && d.context !== v.context) { return false; }
        return true;
      }
    }
  };

  function slice(list) { return Array.prototype.slice.call(list); }

  function readStoredSize() {
    try { return parseSize(window.localStorage.getItem(STORE_KEY)); } catch (e) { return null; }
  }
  function storeSize(size) {
    try { window.localStorage.setItem(STORE_KEY, String(size)); } catch (e) { /* stockage indisponible : sans conséquence */ }
  }

  /* Branche filtres, tri et pagination d'un tableau. cfg (facultatif) : un élément de FILTERS. */
  function setupTable(table, cfg) {
    var body = table.tBodies[0];
    if (!body) { return; }
    var rows = slice(body.rows);
    var params = new URLSearchParams(window.location.search);
    var paginated = table.hasAttribute("data-paginate");
    var defaultSize = parseInt(table.getAttribute("data-paginate"), 10);
    if (!(defaultSize > 0)) { defaultSize = 50; }
    var barNeeded = paginated && rows.length > SIZES[0];

    var size = 0;
    var page = 1;
    var bar = null;
    if (barNeeded) {
      /* ?per= et ?page= valent pour les tableaux à filtres (détections, équipements), puis le choix mémorisé, puis le défaut. */
      size = cfg ? parseSize(params.get("per")) : null;
      if (size === null) { size = readStoredSize(); }
      if (size === null) { size = defaultSize; }
      if (cfg) { page = parseInt(params.get("page"), 10) || 1; }
      bar = buildBar();
    }

    /* Calcule tr.hidden à partir du résultat du filtre (tr.dataset.match) et de la page courante. */
    function showPage() {
      var matching = rows.filter(function (tr) { return tr.dataset.match !== "0"; });
      var w = pageWindow(matching.length, size, page);
      page = w.page;
      rows.forEach(function (tr) { tr.hidden = true; });
      matching.slice(w.start, w.end).forEach(function (tr) { tr.hidden = false; });
      if (bar) { bar.update(w, matching.length); }
      return matching.length;
    }

    var filterApi = cfg ? setupFilters(cfg) : null;

    function buildBar() {
      var caption = table.caption ? table.caption.textContent.trim() : "";
      var nav = document.createElement("nav");
      nav.className = "pager";
      nav.setAttribute("aria-label", "Pagination" + (caption ? " : " + caption : ""));

      var sizeBox = document.createElement("div");
      sizeBox.className = "field pager-size";
      var selId = (table.id || "table") + "-per";
      var label = document.createElement("label");
      label.setAttribute("for", selId);
      label.textContent = "Éléments par page";
      var select = document.createElement("select");
      select.id = selId;
      var choices = SIZES.filter(function (n) { return n > 0; });
      if (choices.indexOf(defaultSize) === -1) { choices.push(defaultSize); choices.sort(function (a, b) { return a - b; }); }
      choices.push(0);
      choices.forEach(function (n) {
        var o = document.createElement("option");
        o.value = String(n);
        o.textContent = n === 0 ? "Tout" : String(n);
        select.appendChild(o);
      });
      select.value = String(size);
      select.addEventListener("change", function () {
        size = parseSize(select.value);
        storeSize(size);
        page = 1;
        showPage();
      });
      sizeBox.appendChild(label);
      sizeBox.appendChild(select);

      var buttons = document.createElement("div");
      buttons.className = "pager-buttons";
      var defs = [
        ["Première", function () { return 1; }],
        ["Précédente", function (w) { return w.page - 1; }],
        ["Suivante", function (w) { return w.page + 1; }],
        ["Dernière", function (w) { return w.pages; }]
      ];
      var last = null;
      var btns = defs.map(function (d) {
        var b = document.createElement("button");
        b.type = "button";
        b.textContent = d[0];
        b.addEventListener("click", function () {
          if (b.getAttribute("aria-disabled") === "true" || !last) { return; }
          page = d[1](last);
          showPage();
          var wrap = table.parentNode;
          if (wrap && wrap.getBoundingClientRect().top < 0) { wrap.scrollIntoView(); }
        });
        buttons.appendChild(b);
        return b;
      });

      var info = document.createElement("p");
      info.className = "pager-info muted";
      info.setAttribute("role", "status");
      info.setAttribute("aria-live", "polite");

      nav.appendChild(sizeBox);
      nav.appendChild(buttons);
      nav.appendChild(info);
      var anchor = table.parentNode && table.parentNode.classList.contains("table-wrap") ? table.parentNode : table;
      anchor.parentNode.insertBefore(nav, anchor.nextSibling);

      return {
        update: function (w, total) {
          last = w;
          btns[0].setAttribute("aria-disabled", String(w.page <= 1));
          btns[1].setAttribute("aria-disabled", String(w.page <= 1));
          btns[2].setAttribute("aria-disabled", String(w.page >= w.pages));
          btns[3].setAttribute("aria-disabled", String(w.page >= w.pages));
          info.textContent = total === 0
            ? "Aucune ligne ne correspond aux filtres."
            : "Page " + w.page + " sur " + w.pages + ", " + (w.start + 1) + " à " + w.end + " sur " + total + ".";
        }
      };
    }

    /* Filtres : mémorise le résultat par ligne, puis laisse la pagination décider de ce qui est visible. */
    function setupFilters(c) {
      var form = document.getElementById(c.form);
      if (!form) { return null; }
      var fields = {};
      c.keys.forEach(function (k) { fields[k] = document.getElementById(c.prefix + k); });
      if (c.keys.some(function (k) { return !fields[k]; })) { return null; }
      var count = document.getElementById(c.prefix + "count");
      form.hidden = false;
      form.addEventListener("submit", function (e) { e.preventDefault(); });

      function filter() {
        var v = {};
        c.keys.forEach(function (k) { v[k] = fields[k].value; });
        v.q = (v.q || "").trim().toLowerCase();
        rows.forEach(function (tr) { tr.dataset.match = c.match(tr.dataset, v) ? "1" : "0"; });
        page = 1;
        var shown = showPage();
        if (count) { count.textContent = shown + " " + c.noun + " correspondent aux filtres, sur " + rows.length + "."; }
      }

      /* Préremplissage depuis l'adresse (ex. detections.html?priority=critique). */
      c.keys.forEach(function (k) {
        var v = params.get(k);
        if (v !== null) { fields[k].value = v; }
        fields[k].addEventListener(k === "q" ? "input" : "change", filter);
      });
      var reset = document.getElementById(c.prefix + "reset");
      if (reset) {
        reset.addEventListener("click", function () {
          c.keys.forEach(function (k) { fields[k].value = ""; });
          filter();
          fields.q.focus();
        });
      }
      return { filter: filter };
    }

    /* Tri : chaque titre de colonne devient un bouton ; le tri porte sur toutes les lignes, pas seulement la page. */
    if (cfg && cfg.sort && table.tHead) {
      var heads = slice(table.tHead.rows[0].cells);
      var cellValue = function (tr, i, kind) {
        var c = tr.cells[i];
        var v = c.getAttribute("data-sort");
        if (v === null) { v = c.textContent.trim().toLowerCase(); }
        return kind === "text" ? v : parseFloat(v);
      };
      heads.forEach(function (th, i) {
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "sort";
        btn.textContent = th.textContent;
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
          page = 1;
          showPage();
        });
      });
    }

    if (filterApi) {
      var wanted = page;          /* ?page= : filter() revient à la page 1, on restaure la demande ensuite */
      filterApi.filter();
      if (wanted > 1) { page = wanted; showPage(); }
    } else {
      showPage();
    }
  }

  slice(document.querySelectorAll("table.data[data-paginate]")).forEach(function (t) {
    setupTable(t, FILTERS[t.id] || null);
  });
})();
