/* Vérification de static/app.js avec un faux DOM minimal (aucune dépendance). Usage : node pagination_check.js chemin/app.js */
"use strict";
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

class El {
  constructor(tag) {
    this.tagName = tag.toUpperCase(); this.children = []; this.parentNode = null; this.attrs = {};
    this.dataset = {}; this.hidden = false; this.value = ""; this.id = ""; this.className = "";
    this._text = null; this.listeners = {};
  }
  get classList() { const self = this; return { contains: (c) => self.className.split(/\s+/).includes(c) }; }
  get nextSibling() { const i = this.parentNode.children.indexOf(this); return this.parentNode.children[i + 1] || null; }
  get textContent() { return this._text !== null ? this._text : this.children.map((c) => c.textContent).join(""); }
  set textContent(v) { this._text = String(v); this.children = []; }
  appendChild(c) { if (c.parentNode) { c.parentNode.children.splice(c.parentNode.children.indexOf(c), 1); } c.parentNode = this; this.children.push(c); this._text = null; return c; }
  insertBefore(c, ref) { c.parentNode = this; const i = ref ? this.children.indexOf(ref) : this.children.length; this.children.splice(i, 0, c); return c; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  hasAttribute(k) { return k in this.attrs; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
  fire(t) { (this.listeners[t] || []).forEach((f) => f({ preventDefault() {} })); }
  click() { this.fire("click"); }
  getBoundingClientRect() { return { top: 0 }; }
  scrollIntoView() {}
  focus() {}
  all(pred, out = []) { this.children.forEach((c) => { if (pred(c)) { out.push(c); } c.all(pred, out); }); return out; }
  get rows() { return this.children.filter((c) => c.tagName === "TR"); }
  get cells() { return this.children; }
}

function makeEnv(search, nRows, store) {
  const root = new El("body");
  const mk = (tag, parent) => { const e = new El(tag); if (parent) { parent.appendChild(e); } return e; };
  function field(id, parent, value) { const e = mk("input", parent); e.id = id; e.value = value || ""; return e; }

  const form = mk("form", root); form.id = "det-filters"; form.hidden = true;
  const f = {};
  ["q", "priority", "site", "zone", "context", "status", "actor"].forEach((k) => { f[k] = field("f-" + k, form); });
  const reset = mk("button", form); reset.id = "f-reset";
  const count = mk("p", form); count.id = "f-count";

  const wrap = mk("div", root); wrap.className = "table-wrap";
  const table = mk("table", wrap); table.id = "det-table"; table.className = "data"; table.attrs["data-paginate"] = "50";
  const cap = mk("caption", table); cap.textContent = "Détections"; table.caption = cap;
  const thead = mk("thead", table); const hr = mk("tr", thead); table.tHead = thead;
  ["prio", "num", "text"].forEach((k, i) => { const th = mk("th", hr); th.textContent = ["Priorité", "Score", "Titre"][i]; th.attrs["data-sort-key"] = k; });
  const tbody = mk("tbody", table); table.tBodies = [tbody];
  const prios = ["critique", "elevee", "moyenne", "faible"];
  for (let i = 0; i < nRows; i++) {
    const tr = mk("tr", tbody);
    tr.dataset = { priority: prios[i % 4], site: "s" + (i % 2), zones: "", context: i % 3 ? "it" : "ot", status: "open", resolved: "0", actors: "", search: "cve-" + i };
    const c0 = mk("td", tr); c0.attrs["data-sort"] = String(i % 4); c0.textContent = prios[i % 4];
    const c1 = mk("td", tr); c1.attrs["data-sort"] = String(i); c1.textContent = String(i);
    const c2 = mk("td", tr); c2.textContent = "t" + i;
  }
  const byId = {};
  root.all((e) => e.id).forEach((e) => { byId[e.id] = e; });
  const document = {
    getElementById: (id) => byId[id] || null,
    querySelectorAll: (sel) => (sel === "table.data[data-paginate]" ? root.all((e) => e.tagName === "TABLE" && e.className.split(/\s+/).includes("data") && e.hasAttribute("data-paginate")) : []),
    createElement: (t) => { const e = new El(t); const orig = e.appendChild.bind(e); e.appendChild = (c) => { orig(c); if (e.tagName === "SELECT" && c.tagName === "OPTION" && !e.value) { e.value = c.value; } return c; }; return e; },
  };
  const window = { location: { search }, localStorage: store };
  const sandbox = { document, window, URLSearchParams, parseInt, parseFloat, String, Math, Object, Array, RegExp };
  const src = fs.readFileSync(process.argv[2], "utf8");
  vm.runInNewContext(src, sandbox);
  const bar = root.all((e) => e.className === "pager")[0] || null;
  return { root, f, form, count, table, tbody, bar, reset, byId };
}
const visible = (env) => env.tbody.rows.filter((r) => !r.hidden);
const memory = () => { const d = {}; return { getItem: (k) => (k in d ? d[k] : null), setItem: (k, v) => { d[k] = v; }, d }; };
const btn = (env, label) => env.bar.all((e) => e.tagName === "BUTTON" && e.textContent === label)[0];
const info = (env) => env.bar.all((e) => e.getAttribute("role") === "status")[0].textContent;

// 1. 120 lignes : 50 visibles, barre, navigation
let env = makeEnv("", 120, memory());
assert.ok(env.bar, "barre présente");
assert.strictEqual(env.form.hidden, false);
assert.strictEqual(visible(env).length, 50);
assert.match(info(env), /Page 1 sur 3, 1 à 50 sur 120/);
assert.strictEqual(env.count.textContent, "120 détection(s) correspondent aux filtres, sur 120.");
btn(env, "Suivante").click();
assert.match(info(env), /Page 2 sur 3, 51 à 100 sur 120/);
assert.strictEqual(visible(env)[0], env.tbody.rows[50]);
btn(env, "Dernière").click();
assert.match(info(env), /Page 3 sur 3, 101 à 120 sur 120/);
assert.strictEqual(btn(env, "Suivante").getAttribute("aria-disabled"), "true");
btn(env, "Suivante").click();  // inactif en dernière page
assert.match(info(env), /Page 3 sur 3/);
btn(env, "Première").click();
assert.match(info(env), /Page 1 sur 3/);

// 2. filtre : ne compte que les lignes correspondantes, retour page 1
btn(env, "Dernière").click();
env.f.priority.value = "critique"; env.f.priority.fire("change");
assert.strictEqual(visible(env).length, 30);
assert.ok(visible(env).every((r) => r.dataset.priority === "critique"));
assert.match(info(env), /Page 1 sur 1, 1 à 30 sur 30/);
assert.strictEqual(env.count.textContent, "30 détection(s) correspondent aux filtres, sur 120.");
env.f.q.value = "zzz"; env.f.q.fire("input");
assert.strictEqual(visible(env).length, 0);
assert.match(info(env), /Aucune ligne/);
env.reset.click();
assert.strictEqual(visible(env).length, 50);

// 3. taille de page : sélecteur, retour page 1, mémorisation
const store = memory();
env = makeEnv("", 120, store);
const select = env.byId["det-table-per"] || env.bar.all((e) => e.tagName === "SELECT")[0];
assert.deepStrictEqual(select.children.map((o) => o.textContent), ["25", "50", "100", "200", "Tout"]);
assert.strictEqual(select.value, "50");
btn(env, "Suivante").click();
select.value = "25"; select.fire("change");
assert.strictEqual(visible(env).length, 25);
assert.match(info(env), /Page 1 sur 5/);
assert.strictEqual(store.d["secveille.pageSize"], "25");
select.value = "0"; select.fire("change");
assert.strictEqual(visible(env).length, 120);
env = makeEnv("", 120, store);   // la taille mémorisée est relue
assert.strictEqual(visible(env).length, 120);
env = makeEnv("", 120, { getItem() { throw new Error("indisponible"); }, setItem() { throw new Error("indisponible"); } });
assert.strictEqual(visible(env).length, 50);   // localStorage cassé : défaut, sans erreur
env.bar.all((e) => e.tagName === "SELECT")[0].fire("change");

// 4. tri sur toutes les lignes, pas seulement la page
env = makeEnv("", 120, memory());
const scoreHead = env.table.tHead.rows[0].cells[1];
scoreHead.children[0].click();   // croissant
btn(env, "Suivante").click();
scoreHead.children[0].click();   // décroissant : retour page 1
assert.match(info(env), /Page 1 sur 3/);
assert.strictEqual(visible(env)[0].cells[1].textContent, "119");
assert.strictEqual(visible(env)[49].cells[1].textContent, "70");

// 5. adresse : filtres préremplis, ?per= et ?page=
env = makeEnv("?priority=critique&per=25&page=2", 120, memory());
assert.strictEqual(env.f.priority.value, "critique");
assert.match(info(env), /Page 2 sur 2, 26 à 30 sur 30/);
env = makeEnv("?per=100&page=2", 120, memory());
assert.match(info(env), /Page 2 sur 2, 101 à 120 sur 120/);
env = makeEnv("?per=7&page=99", 120, memory());   // valeurs invalides : défaut, page ramenée dans les bornes
assert.match(info(env), /Page 3 sur 3/);
env = makeEnv("?per=all", 120, memory());
assert.strictEqual(visible(env).length, 120);

// 6. petit tableau : pas de barre, tout visible
env = makeEnv("", 20, memory());
assert.strictEqual(env.bar, null);
assert.strictEqual(visible(env).length, 20);
env.f.priority.value = "critique"; env.f.priority.fire("change");
assert.strictEqual(visible(env).length, 5);

// 7. page sans tableau : aucun effet, aucune erreur
vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), {
  document: { getElementById: () => null, querySelectorAll: () => [], createElement() { throw new Error("rien à créer"); } },
  window: { location: { search: "" } }, URLSearchParams,
});

// 8. fonctions pures
const lib = require(require("path").resolve(process.argv[2]));
assert.deepStrictEqual(lib.pageWindow(690, 50, 2), { page: 2, pages: 14, start: 50, end: 100 });
assert.deepStrictEqual(lib.pageWindow(0, 50, 3), { page: 1, pages: 1, start: 0, end: 0 });
assert.deepStrictEqual(lib.pageWindow(120, 0, 5), { page: 1, pages: 1, start: 0, end: 120 });
assert.strictEqual(lib.parseSize("200"), 200);
assert.strictEqual(lib.parseSize("Tout"), 0);
assert.strictEqual(lib.parseSize("33"), null);
assert.strictEqual(lib.parseSize(null), null);
console.log("OK");
