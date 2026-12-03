/* صفحه‌های مدیریتی: زمان‌بندی، موجودی، هشدار، انطباق، نصب نرم‌افزار + کنترل از راه دور و موجودی در صفحه‌ی کلاینت.
   همه‌ی متن‌ها با textContent درج می‌شوند (هیچ HTML خارجی تفسیر نمی‌شود). به app.js (توابع $، api، toast) وابسته است. */
"use strict";

/* ================= ابزارهای مشترک ================= */
const mk = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
};
const btn = (label, fn, cls = "") => { const b = mk("button", "btn btn-sm " + cls, label); b.type = "button"; b.onclick = fn; return b; };
const chipEl = (text, cls) => mk("span", "chip " + cls, text);
let _opts = null;
async function opsOptions(force) { if (!_opts || force) _opts = await api("/api/ops/options"); return _opts; }

function table(cols, rows, empty = "موردی وجود ندارد") {
  const t = mk("table", "tbl"), tr = mk("tr");
  cols.forEach(c => tr.append(mk("th", "", c.t)));
  t.append(mk("thead")); t.firstChild.append(tr);
  const tb = mk("tbody");
  if (!rows.length) { const r = mk("tr"), td = mk("td", "empty", empty); td.colSpan = cols.length; r.append(td); tb.append(r); }
  rows.forEach(row => {
    const r = mk("tr");
    cols.forEach(c => {
      const td = mk("td", c.cls || ""), v = c.f(row);
      if (v instanceof Node) td.append(v); else td.textContent = v == null ? "" : v;
      r.append(td);
    });
    tb.append(r);
  });
  t.append(tb);
  return mk("div", "tbl-wrap").appendChild(t).parentNode;
}

function fmtTargets(t) {
  if (!t) return "";
  if (t.all) return "همه‌ی کلاینت‌ها";
  const p = [];
  if (t.groups && t.groups.length) p.push("گروه: " + t.groups.join("، "));
  if (t.hosts && t.hosts.length) p.push(t.hosts.length > 3 ? t.hosts.length + " کلاینت" : t.hosts.join("، "));
  return p.join(" + ") || "—";
}

function makeTargets(o) {
  const box = mk("div", "tp"), mode = mk("select");
  [["all", "همه‌ی کلاینت‌ها"], ["custom", "گروه / کلاینت‌های مشخص"]].forEach(([v, l]) => { const x = mk("option", "", l); x.value = v; mode.append(x); });
  const g = mk("select"), h = mk("select");
  g.multiple = h.multiple = true; g.size = 4; h.size = 7;
  o.groups.forEach(n => { const x = mk("option", "", n); x.value = n; g.append(x); });
  o.clients.forEach(c => { const x = mk("option", "", c.hostname + (c.status === "online" ? "   🟢" : "   ⚪")); x.value = c.hostname; h.append(x); });
  const sub = mk("div", "tp-sub");
  sub.append(mk("div", "hint", "گروه‌ها"), g, mk("div", "hint", "کلاینت‌ها (Ctrl برای انتخاب چندتایی)"), h);
  sub.hidden = true;
  mode.onchange = () => { sub.hidden = mode.value === "all"; };
  box.append(mode, sub);
  return {
    el: box,
    get: () => mode.value === "all" ? { all: true } : { all: false, groups: [...g.selectedOptions].map(x => x.value), hosts: [...h.selectedOptions].map(x => x.value) },
    set: t => {
      t = t || { all: true };
      mode.value = t.all ? "all" : "custom"; sub.hidden = !!t.all;
      [...g.options].forEach(x => { x.selected = (t.groups || []).includes(x.value); });
      [...h.options].forEach(x => { x.selected = (t.hosts || []).includes(x.value); });
    },
  };
}

/* فرم‌ساز: cfg = {title, fields:[{k,label,type,options,show,hint,wide,value,deps,render,get}], onSave(values), saveLabel} */
async function formDialog(cfg) {
  const o = await opsOptions();
  const dlg = mk("dialog", "dlg-wide"), grid = mk("div", "fd-grid"), msg = mk("span", "hint err-text");
  const F = {};
  dlg.append(mk("h3", "", cfg.title), grid);
  cfg.fields.forEach(f => {
    const row = mk("label", "fd-row" + (f.wide ? " fd-wide" : "") + (f.type === "checkbox" ? " fd-check" : ""));
    let el, getv, setv;
    if (f.type === "select") {
      el = mk("select"); getv = () => el.value; setv = v => { el._want = v == null ? "" : v; el.value = el._want; };
    } else if (f.type === "textarea") {
      el = mk("textarea"); el.rows = f.rows || 3; getv = () => el.value; setv = v => { el.value = v == null ? "" : v; };
    } else if (f.type === "checkbox") {
      el = mk("input"); el.type = "checkbox"; getv = () => el.checked; setv = v => { el.checked = !!v; };
    } else if (f.type === "targets") {
      const t = makeTargets(o); el = t.el; getv = t.get; setv = t.set;
    } else if (f.type === "custom") {
      el = mk("div", "fd-custom"); f._last = null; f._val = null;
      getv = () => (f.get ? f.get(el) : null); setv = v => { f._val = v; f._last = null; };
    } else if (f.type === "file") {
      el = mk("input"); el.type = "file"; if (f.accept) el.accept = f.accept; getv = () => el.files[0] || null; setv = () => {};
    } else {
      el = mk("input"); el.type = f.type || "text"; if (f.ph) el.placeholder = f.ph;
      getv = () => el.value; setv = v => { el.value = v == null ? "" : v; };
    }
    if (f.type === "checkbox") row.append(el, mk("span", "", f.label)); else row.append(mk("span", "", f.label), el);
    if (f.hint) row.append(mk("small", "hint", f.hint));
    grid.append(row);
    F[f.k] = { f, row, el, get: getv, set: setv };
    el.addEventListener("input", refresh); el.addEventListener("change", refresh);
  });
  function vals() { const v = {}; cfg.fields.forEach(f => { v[f.k] = F[f.k].get(); }); return v; }
  function refresh() {
    cfg.fields.forEach(f => {                     // مرحله ۱: گزینه‌های پویا (هر کدام به مقادیر فیلدهای قبلی وابسته است)
      if (f.type !== "select" || typeof f.options !== "function") return;
      const x = F[f.k], opts = f.options(vals(), o), sig = JSON.stringify(opts);
      if (x._sig === sig) return;
      const cur = x.el._want != null ? x.el._want : x.el.value;
      x.el._want = null; x.el.innerHTML = "";
      opts.forEach(([val, lab]) => { const op = mk("option", "", lab); op.value = val; x.el.append(op); });
      x._sig = sig;
      x.el.value = [...x.el.options].some(p => p.value === cur) ? cur : (x.el.options[0] ? x.el.options[0].value : "");
    });
    cfg.fields.forEach(f => {                     // مرحله ۲: فیلدهای custom و نمایش/پنهان
      const x = F[f.k], v = vals();
      if (f.type === "custom") {
        const sig = JSON.stringify((f.deps || []).map(d => (d in v ? v[d] : null)));
        if (f._last !== sig) { f._last = sig; x.el.innerHTML = ""; f.render(x.el, v, f._val); f._val = null; }
      }
      x.row.hidden = f.show ? !f.show(vals(), o) : false;
    });
  }
  const bar = mk("div", "modal-actions");
  const save = btn(cfg.saveLabel || "💾 ذخیره", async () => {
    msg.textContent = ""; save.disabled = true;
    try { await cfg.onSave(vals()); dlg.close(); } catch (e) { msg.textContent = "❌ " + e; }
    save.disabled = false;
  }, "btn-primary");
  bar.append(save, btn("انصراف", () => dlg.close()), msg);
  dlg.append(bar);
  document.body.append(dlg);
  dlg.addEventListener("close", () => dlg.remove());
  return {
    el: dlg,
    open(values) {
      values = values || {};
      cfg.fields.forEach(f => { const x = F[f.k]; x._sig = null; if (f.type === "select" && Array.isArray(f.options)) { x.el.innerHTML = ""; f.options.forEach(([v, l]) => { const op = mk("option", "", l); op.value = v; x.el.append(op); }); } });
      cfg.fields.forEach(f => F[f.k].set(f.k in values ? values[f.k] : (f.value !== undefined ? f.value : (f.type === "checkbox" ? false : ""))));
      refresh(); refresh(); dlg.showModal();
    },
  };
}

function showDialog(title, node, buttons = []) {
  const dlg = mk("dialog", "dlg-wide"), bar = mk("div", "modal-actions");
  dlg.append(mk("h3", "", title), node, bar);
  buttons.forEach(b => bar.append(b));
  bar.append(btn("بستن", () => dlg.close()));
  document.body.append(dlg);
  dlg.addEventListener("close", () => dlg.remove());
  dlg.showModal();
  return dlg;
}

const CHANGE_FA = { added: "اضافه شد", removed: "حذف شد", updated: "به‌روز شد", changed: "تغییر کرد" };
const KIND_FA = { sw: "نرم‌افزار", hw: "سخت‌افزار" };
const fa = { once: "یک‌بار", interval: "تکرار", daily: "روزانه", weekly: "هفتگی", on_online: "به‌محض آنلاین‌شدن" };
const DAYS = [["شنبه", 5], ["یکشنبه", 6], ["دوشنبه", 0], ["سه‌شنبه", 1], ["چهارشنبه", 2], ["پنجشنبه", 3], ["جمعه", 4]];
const dayName = n => (DAYS.find(d => d[1] === n) || [""])[0];

/* ================= زمان‌بندی ================= */
async function initSchedulesPage() {
  const root = $("#page-schedules");
  if (!root) return;
  let admin = false;
  const kinds = [["task", "تسک آماده"], ["inventory", "جمع‌آوری موجودی"], ["policy", "سیاست (بررسی/اصلاح)"], ["deploy", "نصب/حذف نرم‌افزار"]];

  function describe(s) {
    if (s.mode === "once") return s.run_at ? "یک‌بار — " + s.run_at.replace("T", " ") : "یک‌بار (فوری)";
    if (s.mode === "interval") return "هر " + s.interval_min + " دقیقه" + (s.run_at ? " (از " + s.run_at.replace("T", " ") + ")" : "");
    if (s.mode === "daily") return "هر روز ساعت " + s.time_of_day;
    if (s.mode === "weekly") return s.weekdays.map(dayName).join("، ") + " ساعت " + s.time_of_day;
    return "هر کلاینت یک‌بار، به‌محض آنلاین‌شدن (" + s.done_hosts + " اجرا شده)";
  }

  async function edit(s) {
    const o = await opsOptions(true);
    const dlg = await formDialog({
      title: s ? "ویرایش زمان‌بندی" : "زمان‌بندی جدید",
      fields: [
        { k: "name", label: "نام", wide: true },
        { k: "kind", label: "نوع کار", type: "select", options: kinds },
        { k: "ref", label: "کدام؟", type: "select", show: v => v.kind !== "inventory",
          options: v => v.kind === "task" ? o.tasks.map(t => [t.id, "[" + t.cat + "] " + t.name]) :
            v.kind === "policy" ? o.policies.map(p => [String(p.id), p.name]) :
            v.kind === "deploy" ? o.packages.map(p => [String(p.id), p.name + " " + p.version]) : [["", "—"]] },
        { k: "params", label: "پارامترها", type: "custom", wide: true, deps: ["kind", "ref"],
          show: v => v.kind !== "inventory",
          render: (el, v, init) => {
            init = init || {};
            if (v.kind === "task") {
              const t = o.tasks.find(x => x.id === v.ref);
              (t ? t.params : []).forEach(p => { const r = mk("label", "fd-row"), i = mk("input"); i.dataset.key = p.key; i.value = init[p.key] != null ? init[p.key] : p.default; r.append(mk("span", "", p.label), i); el.append(r); });
              if (t && t.danger) { el.append(mk("div", "hint err-text", "⚠️ این تسک «حساس» است؛ در فیلد زیر تأیید کنید.")); }
            } else {
              const s2 = mk("select"); s2.dataset.key = "action";
              (v.kind === "policy" ? [["check", "فقط بررسی"], ["fix", "اصلاح ناسازگارها"]] : [["install", "نصب"], ["uninstall", "حذف"], ["detect", "فقط تشخیص نصب‌بودن"]]).forEach(([a, b]) => { const x = mk("option", "", b); x.value = a; s2.append(x); });
              s2.value = init.action || s2.options[0].value; el.append(s2);
            }
          },
          get: el => { const r = {}; $$("[data-key]", el).forEach(i => { r[i.dataset.key] = i.value; }); return r; } },
        { k: "confirm", label: "تأیید می‌کنم که این تسک حساس است و اجرای خودکارش را می‌خواهم", type: "checkbox", wide: true,
          show: v => { const t = o.tasks.find(x => x.id === v.ref); return v.kind === "task" && t && t.danger; } },
        { k: "targets", label: "هدف‌ها", type: "targets", wide: true },
        { k: "mode", label: "الگوی زمانی", type: "select", options: Object.entries(fa) },
        { k: "run_at", label: "زمان اجرا / شروع (اختیاری)", type: "datetime-local", show: v => v.mode === "once" || v.mode === "interval" },
        { k: "interval_min", label: "تکرار هر … دقیقه", type: "number", show: v => v.mode === "interval", hint: "۶۰=ساعتی، ۱۴۴۰=روزی" },
        { k: "time_of_day", label: "ساعت اجرا", type: "time", show: v => v.mode === "daily" || v.mode === "weekly" },
        { k: "weekdays", label: "روزهای هفته", type: "custom", wide: true, deps: ["mode"], show: v => v.mode === "weekly",
          render: (el, v, init) => { DAYS.forEach(([n, d]) => { const l = mk("label", "fd-check"), c = mk("input"); c.type = "checkbox"; c.value = d; c.checked = (init || []).includes(d); l.append(c, mk("span", "", n)); el.append(l); }); },
          get: el => $$("input:checked", el).map(c => +c.value) },
        { k: "offline_policy", label: "اگر کلاینت آفلاین بود", type: "select", show: v => v.mode !== "on_online",
          options: [["wait", "در صف بماند و به‌محض آنلاین‌شدن اجرا شود"], ["skip", "رد شود"]] },
        { k: "wait_hours", label: "حداکثر انتظار در صف (ساعت)", type: "number", show: v => v.mode !== "on_online" && v.offline_policy === "wait", value: 72 },
      ],
      onSave: async v => {
        const body = Object.assign({}, v, { id: s ? s.id : undefined, enabled: s ? s.enabled : true });
        if (v.kind === "inventory") { body.ref = ""; body.params = {}; }
        await api("/api/schedules/save", body); toast("ذخیره شد"); load();
      },
    });
    dlg.open(s ? Object.assign({}, s, { params: s.params, weekdays: s.weekdays }) : { kind: "task", mode: "daily", time_of_day: "02:00", targets: { all: true }, offline_policy: "wait" });
  }

  async function load() {
    let j; try { j = await api("/api/schedules"); admin = (await opsOptions()).is_admin; } catch (e) { return toast(e, true); }
    $("#sch-new").hidden = !admin;
    const box = $("#sch-list"); box.innerHTML = "";
    box.append(table([
      { t: "نام", f: s => { const d = mk("div"); d.append(mk("b", "", s.name), mk("div", "hint", s.ref_label)); return d; } },
      { t: "هدف", f: s => fmtTargets(s.targets) },
      { t: "الگو", f: describe },
      { t: "اجرای بعدی", f: s => !s.enabled ? "غیرفعال" : (s.next_run || (s.mode === "on_online" ? "—" : "انجام شد")) },
      { t: "آخرین اجرا", f: s => s.last_run ? s.last_run + " — " + s.last_status : "—", cls: "det" },
      { t: "صف", f: s => s.waiting ? chipEl(s.waiting + " در انتظار", "chip-pending") : "—" },
      { t: "", cls: "actions", f: s => {
        const d = mk("div", "task-actions");
        if (s.last_execution_id) { const a = mk("a", "btn btn-sm", "نتیجه"); a.href = "/history/" + s.last_execution_id; d.append(a); }
        if (admin) {
          d.append(btn("▶ اجرا الان", async () => { try { await api("/api/schedules/run", { id: s.id }); toast("اجرا شروع شد"); setTimeout(load, 1200); } catch (e) { toast(e, true); } }));
          d.append(btn(s.enabled ? "⏸ توقف" : "▶ فعال", async () => { await api("/api/schedules/toggle", { id: s.id, enabled: !s.enabled }); load(); }));
          d.append(btn("✏️", () => edit(s)));
          d.append(btn("🗑", async () => { if (confirm("این زمان‌بندی حذف شود؟")) { await api("/api/schedules/delete", { id: s.id }); load(); } }, "btn-danger"));
        }
        return d;
      } },
    ], j.schedules, "هنوز زمان‌بندی‌ای ساخته نشده است."));
  }
  $("#sch-new").onclick = () => edit(null);
  load(); setInterval(load, 20000);
}

/* ================= موجودی ================= */
async function initInventoryPage() {
  const root = $("#page-inventory");
  if (!root) return;
  const o = await opsOptions(), admin = o.is_admin;
  let tab = "hw", q = "";
  const tabs = [["hw", "سخت‌افزار"], ["sw", "نرم‌افزارها"], ["sum", "خلاصه‌ی نرم‌افزارها"], ["ch", "تغییرات"]];
  const bar = $("#inv-tabs"), body = $("#inv-body");
  tabs.forEach(([k, l]) => { const b = mk("button", "tab", l); b.dataset.k = k; b.onclick = () => { tab = k; render(); }; bar.append(b); });
  const params = new URLSearchParams(location.search);
  if (params.get("host")) { q = params.get("host"); $("#inv-q").value = q; }

  async function hostDetail(host) {
    const d = await api("/api/inventory/host?host=" + encodeURIComponent(host));
    if (!d.found) return toast("برای این کلاینت هنوز موجودی جمع‌آوری نشده", true);
    const hw = d.hw, wrap = mk("div");
    const kv = [["مدل", (hw.manufacturer || "") + " " + (hw.model || "")], ["سریال", hw.serial], ["BIOS", hw.bios], ["مادربرد", hw.board], ["پردازنده", hw.cpu + " (" + hw.cores + " هسته / " + hw.threads + " نخ)"],
      ["RAM", hw.ram_gb + " GB — " + hw.ram.map(m => m.gb + "GB " + (m.mfr || "") + " " + (m.mhz || "") + "MHz").join(" + ")], ["دیسک‌ها", hw.disks.map(x => x.model + " " + x.gb + "GB").join("؛ ")],
      ["گرافیک", hw.gpu], ["سیستم‌عامل", hw.os + " " + hw.os_ver], ["کاربر", hw.user], ["شبکه", hw.nics.map(n => n.ip + " (" + n.mac + ")").join("؛ ")], ["آخرین بوت", hw.boot], ["زمان جمع‌آوری", d.taken_at]];
    const g = mk("div", "kv"); kv.forEach(([k, v]) => { g.append(mk("b", "", k), mk("span", "", v == null ? "" : v)); });
    wrap.append(g, mk("h4", "", "نرم‌افزارها (" + d.sw.length + ")"),
      table([{ t: "نرم‌افزار", f: r => r.name }, { t: "نسخه", f: r => r.version }, { t: "ناشر", f: r => r.publisher }], d.sw),
      mk("h4", "", "تغییرات اخیر"), table([{ t: "زمان", f: r => r.at }, { t: "نوع", f: r => KIND_FA[r.kind] || r.kind }, { t: "تغییر", f: r => CHANGE_FA[r.change] || r.change }, { t: "مورد", f: r => r.item }, { t: "قبل", f: r => r.old }, { t: "بعد", f: r => r.new }], d.changes));
    showDialog(host, wrap);
  }

  async function render() {
    $$(".tab", bar).forEach(b => b.classList.toggle("on", b.dataset.k === tab));
    const qs = encodeURIComponent(q);
    body.innerHTML = "";
    const csv = { hw: "/inventory/hardware.csv", sw: "/inventory/software.csv?q=" + qs, sum: "/inventory/software-summary.csv?q=" + qs, ch: "/inventory/changes.csv?host=" + qs }[tab];
    $("#inv-csv").href = csv;
    try {
      if (tab === "hw") {
        const j = await api("/api/inventory/hw"), ql = q.toLowerCase();
        const rows = j.rows.filter(r => !ql || JSON.stringify(Object.values(r)).toLowerCase().includes(ql));
        if (j.never.length) body.append(mk("p", "hint", "⚠️ برای " + j.never.length + " کلاینت هنوز موجودی جمع‌آوری نشده: " + j.never.slice(0, 8).join("، ") + (j.never.length > 8 ? " …" : "")));
        body.append(table([
          { t: "کلاینت", f: r => { const a = mk("a", "", r.hostname); a.href = "#"; a.onclick = e => { e.preventDefault(); hostDetail(r.hostname); }; return a; } },
          { t: "مدل", f: r => (r.manufacturer + " " + r.model).trim() }, { t: "سریال", f: r => r.serial }, { t: "پردازنده", f: r => r.cpu },
          { t: "RAM", f: r => r.ram_gb + " GB" }, { t: "دیسک", f: r => r.disks, cls: "det" }, { t: "سیستم‌عامل", f: r => r.os }, { t: "کاربر", f: r => r.user },
          { t: "IP", f: r => r.ip }, { t: "نرم‌افزار", f: r => r.sw_count }, { t: "به‌روزرسانی", f: r => r.taken_at },
        ], rows, "هنوز موجودی‌ای جمع‌آوری نشده — دکمه‌ی «جمع‌آوری موجودی» را بزنید."));
      } else if (tab === "sw") {
        const j = await api("/api/inventory/sw?q=" + qs);
        body.append(table([{ t: "کلاینت", f: r => r.hostname }, { t: "نرم‌افزار", f: r => r.name }, { t: "نسخه", f: r => r.version }, { t: "ناشر", f: r => r.publisher }, { t: "تاریخ نصب", f: r => r.install_date }], j.rows));
      } else if (tab === "sum") {
        const j = await api("/api/inventory/sw?summary=1&q=" + qs);
        body.append(table([{ t: "نرم‌افزار", f: r => r.name }, { t: "نسخه", f: r => r.version }, { t: "ناشر", f: r => r.publisher }, { t: "تعداد کلاینت", f: r => r.hosts }], j.rows));
      } else {
        const j = await api("/api/inventory/changes?host=" + qs), L = CHANGE_FA;
        body.append(table([{ t: "زمان", f: r => r.at }, { t: "کلاینت", f: r => r.hostname }, { t: "نوع", f: r => KIND_FA[r.kind] || r.kind },
          { t: "تغییر", f: r => L[r.change] || r.change }, { t: "مورد", f: r => r.item }, { t: "قبل", f: r => r.old }, { t: "بعد", f: r => r.new }], j.rows, "تغییری ثبت نشده است."));
      }
    } catch (e) { toast(e, true); }
  }
  let tm; $("#inv-q").addEventListener("input", e => { q = e.target.value; clearTimeout(tm); tm = setTimeout(render, 300); });
  $$(".admin-only", root).forEach(x => { x.hidden = !admin; });
  $("#inv-collect").onclick = async () => { try { const r = await api("/api/inventory/collect", { targets: { all: true } }); toast("جمع‌آوری برای " + r.hosts + " کلاینت شروع شد؛ چند دقیقه بعد صفحه را تازه کنید"); } catch (e) { toast(e, true); } };
  $("#inv-daily").onclick = async () => { try { await api("/api/inventory/enable-daily", {}); toast("جمع‌آوری روزانه (ساعت ۱۲:۳۰) فعال شد — در صفحه‌ی زمان‌بندی قابل تغییر است"); } catch (e) { toast(e, true); } };
  render();
}

/* ================= هشدارها ================= */
async function initAlertsPage() {
  const root = $("#page-alerts");
  if (!root) return;
  const o = await opsOptions(), admin = o.is_admin;
  let tab = "open";
  const tabs = [["open", "رویدادهای باز"], ["resolved", "رفع‌شده‌ها"], ["rules", "قانون‌ها"]].concat(admin ? [["settings", "اعلان‌ها (تلفن/وب‌هوک)"]] : []);
  const bar = $("#al-tabs"), body = $("#al-body");
  tabs.forEach(([k, l]) => { const b = mk("button", "tab", l); b.dataset.k = k; b.onclick = () => { tab = k; render(); }; bar.append(b); });
  const CH = { ui: "نمایش در پنل", voip: "تماس تلفن (VoIP)", webhook: "وب‌هوک" };

  async function editRule(r) {
    const j = await api("/api/alerts/rules");
    const dlg = await formDialog({
      title: r ? "ویرایش قانون" : "قانون هشدار جدید",
      fields: [
        { k: "name", label: "نام", wide: true },
        { k: "type", label: "شرط", type: "select", options: Object.entries(j.types).map(([k, v]) => [k, v.label]) },
        { k: "threshold", label: "آستانه", type: "number", show: v => !["av_off", "noncompliant"].includes(v.type), hint: "واحد بر اساس شرط: آفلاین=دقیقه، دیسک/RAM=درصد، ری‌استارت=روز" },
        { k: "targets", label: "کلاینت‌های تحت پایش", type: "targets", wide: true },
        { k: "channels", label: "اعلان به", type: "custom", wide: true, deps: [],
          render: (el, v, init) => { Object.entries(CH).forEach(([c, l]) => { const lab = mk("label", "fd-check"), i = mk("input"); i.type = "checkbox"; i.value = c; i.checked = (init || ["ui"]).includes(c); if (c === "ui") { i.checked = true; i.disabled = true; } lab.append(i, mk("span", "", l)); el.append(lab); }); },
          get: el => $$("input:checked", el).map(i => i.value) },
        { k: "repeat_min", label: "تکرار اعلان تا زمان رفع (دقیقه، ۰ = فقط یک‌بار)", type: "number", value: 0 },
        { k: "notify_resolved", label: "وقتی مشکل رفع شد هم اعلان بده", type: "checkbox" },
      ],
      onSave: async v => { await api("/api/alerts/rules/save", Object.assign({}, v, { id: r ? r.id : undefined, enabled: r ? r.enabled : true })); toast("ذخیره شد"); render(); },
    });
    dlg.open(r || { type: "offline", threshold: 30, targets: { all: true }, channels: ["ui"] });
  }

  async function settings() {
    const j = await api("/api/alerts/settings"), s = j.settings, wrap = mk("div");
    const dlg = await formDialog({
      title: "تنظیمات اعلان",
      fields: [
        { k: "v_enabled", label: "تماس تلفن VoIP (Asterisk AMI) فعال باشد", type: "checkbox", wide: true },
        { k: "v_host", label: "آدرس AMI (IP سرور Asterisk/Issabel)", ph: "192.168.1.10" },
        { k: "v_port", label: "پورت AMI", type: "number", value: 5038 },
        { k: "v_user", label: "کاربر AMI" }, { k: "v_secret", label: "رمز AMI", type: "password" },
        { k: "v_numbers", label: "شماره‌ها (با ویرگول؛ داخلی یا خارجی)", wide: true, ph: "101, 09121234567" },
        { k: "v_channel_tpl", label: "الگوی کانال", hint: "PJSIP/{number} یا SIP/{number} یا Local/{number}@from-internal" },
        { k: "v_context", label: "context در dialplan", value: "dcc-alert" }, { k: "v_exten", label: "exten", value: "s" },
        { k: "v_mode", label: "نحوه‌ی تماس", type: "select", options: [["all", "با همه‌ی شماره‌ها هم‌زمان"], ["first", "فقط شماره‌ی اول"]] },
        { k: "v_max", label: "سقف تماس در ساعت", type: "number", value: 6, hint: "برای جلوگیری از طوفان تماس" },
        { k: "w_enabled", label: "وب‌هوک (بله، تلگرام، ntfy، n8n …) فعال باشد", type: "checkbox", wide: true },
        { k: "w_url", label: "آدرس وب‌هوک", wide: true, ph: "https://…" },
        { k: "w_auth", label: "هدر احراز هویت (اختیاری، مثل  Authorization: Bearer xxx)", wide: true, type: "password" },
        { k: "w_tls", label: "گواهی TLS بررسی شود", type: "checkbox", value: true },
      ],
      onSave: async v => {
        await api("/api/alerts/settings", { voip: { enabled: v.v_enabled, host: v.v_host, port: v.v_port, user: v.v_user, secret: v.v_secret, numbers: v.v_numbers,
          channel_tpl: v.v_channel_tpl, context: v.v_context, exten: v.v_exten, mode: v.v_mode, max_per_hour: v.v_max },
          webhook: { enabled: v.w_enabled, url: v.w_url, auth_header: v.w_auth, verify_tls: v.w_tls } });
        toast("تنظیمات ذخیره شد");
      },
    });
    const v = s.voip, w = s.webhook;
    dlg.open({ v_enabled: v.enabled, v_host: v.host, v_port: v.port, v_user: v.user, v_secret: v.secret, v_numbers: v.numbers.join(", "), v_channel_tpl: v.channel_tpl,
      v_context: v.context, v_exten: v.exten, v_mode: v.mode, v_max: v.max_per_hour, w_enabled: w.enabled, w_url: w.url, w_auth: w.auth_header, w_tls: w.verify_tls });
  }

  async function render() {
    $$(".tab", bar).forEach(b => b.classList.toggle("on", b.dataset.k === tab));
    body.innerHTML = "";
    try {
      if (tab === "open" || tab === "resolved") {
        const j = await api("/api/alerts/events?state=" + tab);
        body.append(table([
          { t: "کلاینت", f: e => e.hostname }, { t: "قانون", f: e => e.rule_name }, { t: "پیام", f: e => e.message, cls: "det" },
          { t: "شروع", f: e => e.opened_at }, tab === "resolved" ? { t: "رفع", f: e => e.resolved_at } : { t: "اعلان‌ها", f: e => e.notified ? e.notified + " بار" : "—" },
          { t: "", f: e => tab === "open" ? (e.acked_by ? chipEl("دیده شد: " + e.acked_by, "chip-gray") : (admin ? btn("✔ دیدم", async () => { await api("/api/alerts/ack", { id: e.id }); render(); }) : "")) : "" },
        ], j.events, tab === "open" ? "هیچ هشدار بازی وجود ندارد ✅" : "موردی نیست."));
      } else if (tab === "rules") {
        const j = await api("/api/alerts/rules");
        const tools = mk("div", "task-actions");
        if (admin) { tools.append(btn("➕ قانون جدید", () => editRule(null), "btn-primary")); if (!j.rules.length) tools.append(btn("ساخت قانون‌های پیشنهادی", async () => { try { await api("/api/alerts/rules/seed", {}); render(); } catch (e) { toast(e, true); } })); }
        body.append(tools, table([
          { t: "نام", f: r => r.name }, { t: "شرط", f: r => r.type_label + (["av_off", "noncompliant"].includes(r.type) ? "" : " (" + r.threshold + " " + (j.types[r.type].unit) + ")") },
          { t: "هدف", f: r => fmtTargets(r.targets) }, { t: "اعلان", f: r => r.channels.map(c => CH[c]).join("، ") }, { t: "باز", f: r => r.open ? chipEl(r.open, "chip-red") : "0" },
          { t: "", cls: "actions", f: r => { const d = mk("div", "task-actions"); if (admin) { d.append(btn("✏️", () => editRule(r)), btn(r.enabled ? "⏸" : "▶", async () => { await api("/api/alerts/rules/save", Object.assign({}, r, { enabled: !r.enabled })); render(); }), btn("🗑", async () => { if (confirm("قانون حذف شود؟")) { await api("/api/alerts/rules/delete", { id: r.id }); render(); } }, "btn-danger")); } return d; } },
        ], j.rules, "قانونی تعریف نشده است."));
      } else {
        const j = await api("/api/alerts/settings"), pre = mk("pre", "task-cmd");
        pre.dir = "ltr";
        pre.textContent = "; /etc/asterisk/extensions_custom.conf  (نمونه‌ی dialplan برای تماس هشدار)\n[dcc-alert]\nexten => s,1,Answer()\n same => n,Wait(1)\n same => n,Playback(beep)\n same => n,Festival(${ALERT_TEXT_EN})   ; یا هر موتور TTS دیگر؛ در نبود TTS می‌توانید یک فایل صوتی پخش کنید\n same => n,Wait(1)\n same => n,Hangup()\n\n; متغیرهای رسیده: ALERT_TEXT (فارسی)، ALERT_TEXT_EN (انگلیسی)، ALERT_COUNT، ALERT_KIND\n; در manager.conf: کاربری با  write = originate  و permit فقط برای IP این سرور";
        const tools = mk("div", "task-actions");
        tools.append(btn("⚙️ ویرایش تنظیمات", settings, "btn-primary"),
          btn("📞 تماس آزمایشی", async () => { toast("… در حال برقراری تماس آزمایشی (ممکن است چند ثانیه طول بکشد)", false, 30000); try { const r = await api("/api/alerts/test", { channel: "voip" }); toast(r.results.map(x => (x.ok ? "✅ " : "❌ ") + x.detail).join(" | ") || "کانال فعال نیست", !r.results.every(x => x.ok)); render(); } catch (e) { toast(e, true); } }),
          btn("🔔 وب‌هوک آزمایشی", async () => { toast("… در حال ارسال", false, 30000); try { const r = await api("/api/alerts/test", { channel: "webhook" }); toast(r.results.map(x => (x.ok ? "✅ " : "❌ ") + x.detail).join(" | ") || "کانال فعال نیست", !r.results.every(x => x.ok)); render(); } catch (e) { toast(e, true); } }));
        body.append(tools, mk("h4", "", "نمونه‌ی dialplan"), pre, mk("h4", "", "لاگ ارسال‌ها"),
          table([{ t: "زمان", f: r => r.at }, { t: "کانال", f: r => r.channel }, { t: "نتیجه", f: r => r.ok ? "✅" : "❌" }, { t: "جزئیات", f: r => r.detail, cls: "det" }, { t: "متن", f: r => r.summary, cls: "det" }], j.log, "هنوز اعلانی ارسال نشده است."));
      }
    } catch (e) { toast(e, true); }
  }
  render();
}

/* ================= انطباق ================= */
async function initCompliancePage() {
  const root = $("#page-compliance");
  if (!root) return;
  const o = await opsOptions(), admin = o.is_admin;
  const tpls = (await api("/api/compliance/templates")).templates;
  const INTERVALS = [[0, "فقط دستی"], [15, "هر ۱۵ دقیقه"], [60, "هر ساعت"], [360, "هر ۶ ساعت"], [1440, "روزانه"]];
  $("#cp-new").hidden = !admin;

  async function edit(p) {
    const dlg = await formDialog({
      title: p ? "ویرایش سیاست" : "سیاست جدید",
      fields: [
        { k: "template", label: "قالب سیاست", type: "select", wide: true, options: tpls.map(t => [t.id, "[" + t.cat + "] " + t.name]) },
        { k: "_desc", label: "", type: "custom", wide: true, deps: ["template"], render: (el, v) => { const t = tpls.find(x => x.id === v.template); el.append(mk("div", "hint", t ? t.desc + (t.fixable ? "" : " (فقط بررسی)") + (t.reboot ? " — اصلاح نیاز به ری‌استارت دارد" : "") : "")); }, get: () => null },
        { k: "name", label: "نام سیاست", wide: true },
        { k: "params", label: "پارامترها", type: "custom", wide: true, deps: ["template"],
          show: v => { const t = tpls.find(x => x.id === v.template); return t && t.params.length; },
          render: (el, v, init) => { init = init || {}; const t = tpls.find(x => x.id === v.template); (t ? t.params : []).forEach(q => { const r = mk("label", "fd-row"), i = mk("input"); i.dataset.key = q.key; i.value = init[q.key] != null ? init[q.key] : q.default; r.append(mk("span", "", q.label), i); el.append(r); }); },
          get: el => { const r = {}; $$("[data-key]", el).forEach(i => { r[i.dataset.key] = i.value; }); return r; } },
        { k: "targets", label: "کلاینت‌ها", type: "targets", wide: true },
        { k: "interval_min", label: "فاصله‌ی بررسی خودکار", type: "select", options: INTERVALS.map(([a, b]) => [String(a), b]) },
        { k: "enforce", label: "کلاینت ناسازگار خودکار اصلاح شود (حداکثر ۵ بار تلاش)", type: "checkbox", wide: true, show: v => { const t = tpls.find(x => x.id === v.template); return t && t.fixable; } },
      ],
      onSave: async v => { await api("/api/compliance/save", Object.assign({}, v, { id: p ? p.id : undefined, enabled: p ? p.enabled : true, interval_min: +v.interval_min })); toast("ذخیره شد"); load(); },
    });
    dlg.open(p ? Object.assign({}, p, { interval_min: String(p.interval_min) }) : { template: tpls[0].id, name: tpls[0].name, targets: { all: true }, interval_min: "360" });
  }

  async function details(p) {
    const j = await api("/api/compliance/results?id=" + p.id), L = { "سازگار": "chip-online", "ناسازگار": "chip-red", "نامشخص": "chip-gray" };
    const csv = mk("a", "btn btn-sm", "⬇ CSV"); csv.href = "/compliance/" + p.id + ".csv";
    showDialog(p.name + " — " + j.policy.template, table([
      { t: "کلاینت", f: r => r.hostname + (r.online ? "" : "  (آفلاین)") }, { t: "وضعیت", f: r => chipEl(r.state, L[r.state]) }, { t: "جزئیات", f: r => r.detail, cls: "det" },
      { t: "آخرین بررسی", f: r => r.checked_at }, { t: "آخرین اصلاح", f: r => r.fixed_at || "—" }, { t: "تلاش اصلاح", f: r => r.fix_attempts },
    ], j.rows), [csv]);
  }

  async function load() {
    const j = await api("/api/compliance/summary"), box = $("#cp-list");
    box.innerHTML = "";
    box.append(table([
      { t: "سیاست", f: p => { const d = mk("div"); d.append(mk("b", "", p.name), mk("div", "hint", p.template_name + (p.enforce ? " — اصلاح خودکار ✔" : ""))); return d; } },
      { t: "هدف", f: p => fmtTargets(p.targets) },
      { t: "وضعیت", f: p => { const d = mk("div", "bar"); const t = p.total || 1;
        [["ok", p.compliant], ["bad", p.noncompliant], ["unk", p.unknown]].forEach(([c, n]) => { if (n) { const s = mk("span", "bar-" + c, String(n)); s.style.width = (100 * n / t) + "%"; d.append(s); } });
        const w = mk("div"); w.append(d, mk("div", "hint", p.compliant + " سازگار · " + p.noncompliant + " ناسازگار · " + p.unknown + " نامشخص (از " + p.total + ")")); return w; } },
      { t: "", cls: "actions", f: p => { const d = mk("div", "task-actions");
        d.append(btn("📋 گزارش", () => details(p).catch(e => toast(e, true)), "btn-primary"));
        if (admin) {
          d.append(btn("🔍 بررسی الان", async () => { try { const r = await api("/api/compliance/run", { id: p.id, action: "check" }); toast("بررسی روی " + r.hosts + " کلاینت شروع شد"); setTimeout(load, 4000); } catch (e) { toast(e, true); } }));
          if (p.fixable && p.noncompliant) d.append(btn("🛠 اصلاح ناسازگارها (" + p.noncompliant + ")", async () => { if (!confirm("روی " + p.noncompliant + " کلاینت ناسازگار اصلاح اجرا شود؟")) return; try { const r = await api("/api/compliance/run", { id: p.id, action: "fix" }); toast("اصلاح روی " + r.hosts + " کلاینت شروع شد"); setTimeout(load, 5000); } catch (e) { toast(e, true); } }));
          d.append(btn("✏️", () => edit(p)), btn("🗑", async () => { if (confirm("سیاست و نتایجش حذف شود؟")) { await api("/api/compliance/delete", { id: p.id }); load(); } }, "btn-danger"));
        }
        return d; } },
    ], j.policies, "هنوز سیاستی تعریف نشده است."));
  }
  $("#cp-new").onclick = () => edit(null);
  load(); setInterval(load, 30000);
}

/* ================= نصب نرم‌افزار ================= */
async function initPackagesPage() {
  const root = $("#page-packages");
  if (!root) return;
  const o = await opsOptions(), admin = o.is_admin;
  $("#pk-new").hidden = !admin;
  const DET = [["none", "بدون قانون تشخیص (فقط کد خروج)"], ["registry", "نام در لیست نرم‌افزارهای نصب‌شده (با * مثل Notepad++*)"], ["msi_code", "ProductCode (فقط MSI) مثل {GUID}"], ["file", "وجود یک فایل (مسیر کامل)"]];
  const metaFields = [
    { k: "name", label: "نام نرم‌افزار" }, { k: "version", label: "نسخه" },
    { k: "silent_args", label: "آرگومان‌های نصب بی‌صدا", wide: true, hint: "MSI: خودکار /qn /norestart اضافه می‌شود؛ اینجا فقط موارد اضافه (مثل ALLUSERS=1). EXE: مثل /S یا /VERYSILENT /NORESTART" },
    { k: "detect_type", label: "قانون تشخیص نصب‌بودن", type: "select", options: DET, wide: true },
    { k: "detect_value", label: "مقدار قانون تشخیص", wide: true, show: v => v.detect_type !== "none" },
    { k: "detect_version", label: "حداقل نسخه (اختیاری)", ph: "8.0.1", show: v => v.detect_type !== "none" && v.detect_type !== "msi_code" },
    { k: "uninstall_cmd", label: "دستور حذف (اختیاری)", wide: true, hint: "خالی = از ProductCode یا UninstallString رجیستری استفاده می‌شود" },
    { k: "timeout", label: "حداکثر زمان نصب (ثانیه)", type: "number", value: 900 }, { k: "notes", label: "توضیح", wide: true },
  ];

  async function create() {
    const dlg = await formDialog({
      title: "بسته‌ی جدید (MSI / EXE)",
      fields: [{ k: "file", label: "فایل نصب (.msi یا .exe)", type: "file", accept: ".msi,.exe", wide: true }].concat(metaFields),
      saveLabel: "⬆ آپلود و ذخیره",
      onSave: v => new Promise((res, rej) => {
        if (!v.file) return rej("فایلی انتخاب نشده است");
        const fd = new FormData(); fd.append("file", v.file);
        Object.entries(v).forEach(([k, x]) => { if (k !== "file") fd.append(k, x); });
        const x = new XMLHttpRequest(); x.open("POST", "/api/packages/upload");
        x.setRequestHeader("X-CSRFToken", window.CSRF);
        x.upload.onprogress = e => { if (e.lengthComputable) toast("در حال آپلود… " + Math.round(100 * e.loaded / e.total) + "٪", false, 60000); };
        x.onload = () => { let j = {}; try { j = JSON.parse(x.responseText); } catch (e) { /* ignore */ } if (x.status === 200) { toast("آپلود شد — SHA256: " + j.sha256.slice(0, 16) + "…"); load(); res(); } else rej(j.error || ("خطای " + x.status)); };
        x.onerror = () => rej("خطای شبکه"); x.send(fd);
      }),
    });
    dlg.open({ detect_type: "registry", timeout: 900 });
  }
  async function editMeta(p) {
    const dlg = await formDialog({ title: "ویرایش «" + p.name + "»", fields: metaFields,
      onSave: async v => { await api("/api/packages/update", Object.assign({}, v, { id: p.id })); toast("ذخیره شد"); load(); } });
    dlg.open(p);
  }
  async function deploy(p) {
    const dlg = await formDialog({
      title: "اجرا: " + p.name + " " + p.version,
      fields: [
        { k: "action", label: "عملیات", type: "select", options: [["install", "نصب"], ["uninstall", "حذف"], ["detect", "فقط بررسی نصب‌بودن"]] },
        { k: "targets", label: "هدف‌ها", type: "targets", wide: true },
        { k: "delivery", label: "روش رساندن فایل به کلاینت", type: "select", show: v => v.action === "install",
          options: [["auto", "خودکار: اول کپی SMB از کنسول، در صورت شکست دانلود HTTP"], ["smb", "فقط SMB (کنسول روی C$ کلاینت کپی می‌کند)"], ["http", "فقط HTTP (کلاینت از کنسول دانلود می‌کند)"]],
          hint: "SMB نیاز به اتصال کلاینت به کنسول ندارد؛ ولی پروسه‌ی کنسول باید ادمین دامین باشد." },
        { k: "mode", label: "زمان اجرا", type: "select", options: [["now", "همین حالا (آفلاین‌ها در صف می‌مانند)"], ["on_online", "برای هر کلاینت، به‌محض آنلاین‌شدن (یک‌بار)"], ["once", "در زمان مشخص"]] },
        { k: "run_at", label: "زمان", type: "datetime-local", show: v => v.mode === "once" },
        { k: "ok", label: "تأیید می‌کنم که این عملیات روی کلاینت‌های انتخابی اجرا شود", type: "checkbox", wide: true, show: v => v.action !== "detect" },
      ],
      onSave: async v => {
        if (v.action !== "detect" && !v.ok) throw "تأیید لازم است";
        const r = await api("/api/packages/deploy", Object.assign({}, v, { id: p.id })); toast(r.status || "زمان‌بندی شد"); setTimeout(load, 3000);
      },
    });
    dlg.open({ action: "install", mode: "now", delivery: "auto", targets: { all: false, groups: [], hosts: [] } });
  }
  async function states(p) {
    const j = await api("/api/packages/states?id=" + p.id), L = { installed: "chip-online", missing: "chip-gray", failed: "chip-red", unknown: "chip-pending" };
    const F = { installed: "نصب است", missing: "نصب نیست", failed: "ناموفق", unknown: "نامشخص" };
    const csv = mk("a", "btn btn-sm", "⬇ CSV"); csv.href = "/packages/" + p.id + ".csv";
    showDialog(p.name, table([{ t: "کلاینت", f: r => r.hostname + (r.online ? "" : " (آفلاین)") }, { t: "وضعیت", f: r => chipEl(F[r.state], L[r.state]) }, { t: "نسخه", f: r => r.version }, { t: "جزئیات", f: r => r.detail, cls: "det" }, { t: "آخرین بررسی", f: r => r.checked_at }], j.rows), [csv]);
  }

  async function load() {
    const j = await api("/api/packages"), box = $("#pk-list");
    box.innerHTML = "";
    box.append(table([
      { t: "نرم‌افزار", f: p => { const d = mk("div"); d.append(mk("b", "", p.name + " " + p.version), mk("div", "hint", p.filename + " — " + (p.size / 1048576).toFixed(1) + " MB")); return d; } },
      { t: "تشخیص", f: p => p.detect_type === "none" ? "—" : p.detect_value, cls: "det" },
      { t: "وضعیت در کلاینت‌ها", f: p => { const d = mk("div", "task-actions"); [["installed", p.installed, "chip-online"], ["missing", p.missing, "chip-gray"], ["failed", p.failed, "chip-red"]].forEach(([k, n, c]) => { if (n) d.append(chipEl({ installed: "نصب", missing: "ناموجود", failed: "ناموفق" }[k] + " " + n, c)); }); return d.children.length ? d : "—"; } },
      { t: "", cls: "actions", f: p => { const d = mk("div", "task-actions"); d.append(btn("📊 وضعیت", () => states(p).catch(e => toast(e, true))));
        if (admin) d.append(btn("🚀 اجرا", () => deploy(p), "btn-primary"), btn("✏️", () => editMeta(p)), btn("🗑", async () => { if (confirm("بسته و فایلش حذف شود؟")) { await api("/api/packages/delete", { id: p.id }); load(); } }, "btn-danger")); return d; } },
    ], j.packages, "هنوز بسته‌ای اضافه نشده است."));
    $("#pk-max").textContent = j.max_mb;
  }
  $("#pk-new").onclick = create;
  load(); setInterval(load, 30000);
}

/* ================= صفحه‌ی کلاینت: کنترل از راه دور + موجودی ================= */
async function initClientOps() {
  const root = $("#remote-box");
  if (!root) return;
  const host = window.HOSTNAME, o = await opsOptions(), admin = o.is_admin;
  const out = $("#remote-sessions");
  if (!admin) { root.hidden = true; } else {
    $("#remote-rdp").href = "/remote/" + host + ".rdp";
    $("#remote-load").onclick = async () => {
      out.innerHTML = ""; out.append(mk("p", "hint", "… در حال خواندن سشن‌ها"));
      try {
        const j = await api("/api/remote/sessions", { host });
        out.innerHTML = "";
        if (j.error) out.append(mk("p", "hint err-text", "❌ " + j.error));
        const link = (s, ctl, consent, label) => { const a = mk("a", "btn btn-sm" + (ctl && !consent ? " btn-danger" : ""), label); a.href = "/remote/" + host + "/shadow?id=" + s.id + "&control=" + (ctl ? 1 : 0) + "&consent=" + (consent ? 1 : 0); return a; };
        out.append(table([
          { t: "کاربر", f: s => s.user }, { t: "سشن", f: s => s.session || "(قطع‌شده)" }, { t: "ID", f: s => s.id }, { t: "وضعیت", f: s => s.state }, { t: "بیکاری", f: s => s.idle }, { t: "ورود", f: s => s.logon },
          { t: "", cls: "actions", f: s => { const d = mk("div", "task-actions"); d.append(link(s, true, true, "🖱 کنترل (با اجازه‌ی کاربر)"), link(s, false, true, "👁 فقط مشاهده"), link(s, true, false, "⚡ کنترل بدون پرسش")); return d; } },
        ], j.sessions, "کاربری وارد سیستم نیست (برای این حالت «اتصال RDP» را بزنید)."));
        (j.tools || []).forEach(t => { const a = mk("a", "btn btn-sm", "🔗 " + t.name); a.href = t.url; a.target = "_blank"; a.rel = "noopener"; out.append(a); });
      } catch (e) { out.innerHTML = ""; out.append(mk("p", "hint err-text", "❌ " + e)); }
    };
  }
  /* موجودی همین کلاینت */
  const inv = $("#inv-box");
  if (inv) {
    const render = async () => {
      const d = await api("/api/inventory/host?host=" + encodeURIComponent(host)), s = $("#inv-summary");
      if (!d.found) { s.textContent = "هنوز موجودی‌ای جمع‌آوری نشده است."; return; }
      const hw = d.hw;
      s.textContent = (hw.manufacturer || "") + " " + (hw.model || "") + " — سریال " + (hw.serial || "?") + " — " + hw.cpu + " — RAM " + hw.ram_gb + "GB — " + d.sw.length + " نرم‌افزار — آخرین جمع‌آوری: " + d.taken_at + (d.changes.length ? " — آخرین تغییر: " + d.changes[0].at + " (" + d.changes[0].item + ")" : "");
      $("#inv-full").href = "/inventory?host=" + encodeURIComponent(host);
    };
    render().catch(() => {});
    if (admin) $("#inv-now").onclick = async () => { try { await api("/api/inventory/collect", { host }); toast("جمع‌آوری شروع شد؛ چند ثانیه بعد تازه می‌شود"); setTimeout(() => render().catch(() => {}), 9000); } catch (e) { toast(e, true); } };
    else $("#inv-now").hidden = true;
  }
}

/* ================= UltraVNC ================= */
function vncLink(host, port) { return "/remote/" + encodeURIComponent(host) + "/vnc.cmd?port=" + port; }

async function vncQuick(host) {
  /* دکمه‌ی داشبورد: وضعیت را از خود کلاینت می‌خواند، سپس فایل راه‌انداز را با پورت درست دانلود می‌کند */
  toast("… بررسی UltraVNC روی " + host, false, 20000);
  let st;
  try { st = await api("/api/vnc/status", { host }); } catch (e) { return toast(e, true); }
  if (!st.ok) return toast("❌ " + st.error, true);
  if (!st.ports.length) return toast("❌ " + (st.warnings[0] || "UltraVNC روی این کلاینت در دسترس نیست") + " — برای جزئیات صفحه‌ی کلاینت را باز کنید.", true);
  const port = st.ports[0];
  toast("✅ پورت " + port + (st.ports.length > 1 ? " (از " + st.ports.join("، ") + ")" : "") + " — فایل راه‌انداز دانلود می‌شود" + (st.warnings.length ? " ⚠️ " + st.warnings[0] : ""));
  const a = document.createElement("a"); a.href = vncLink(host, port); document.body.append(a); a.click(); a.remove();
}

async function initVncBox() {
  const btn0 = $("#vnc-check");
  if (!btn0) return;
  const host = window.HOSTNAME, out = $("#vnc-out");
  btn0.onclick = async () => {
    out.innerHTML = ""; out.append(mk("p", "hint", "… در حال خواندن وضعیت از کلاینت"));
    try {
      const st = await api("/api/vnc/status", { host });
      out.innerHTML = "";
      if (!st.ok) { out.append(mk("p", "hint err-text", "❌ " + st.error)); return; }
      const chips = mk("div", "task-actions");
      chips.append(chipEl(st.installed ? "نصب است" + (st.version ? " — " + st.version : "") : "نصب نیست", st.installed ? "chip-online" : "chip-gray"));
      if (st.service) chips.append(chipEl("سرویس " + st.service.name + ": " + st.service.state + " / " + st.service.start, st.service.state === "Running" ? "chip-online" : "chip-red"));
      out.append(chips);
      st.warnings.forEach(w => out.append(mk("p", "hint err-text", "⚠️ " + w)));
      if (st.others.length) out.append(mk("p", "hint", "برنامه‌های VNC دیگر روی کلاینت: " + st.others.map(o => o.proc + " (پورت " + o.port + ")").join("، ")));
      if (st.ports.length) {
        out.append(table([
          { t: "پورت UltraVNC", f: p => p }, { t: "قابل‌دسترس از سرور کنسول", f: p => st.reachable[String(p)] ? "✅ بله" : "❌ خیر (فایروال کلاینت یا مسیر شبکه)" },
          { t: "", cls: "actions", f: p => { const a = mk("a", "btn btn-sm btn-primary", "🖥️ اتصال به پورت " + p); a.href = vncLink(host, p); return a; } },
        ], st.ports));
        out.append(mk("p", "hint", "فایل .cmd را اجرا کنید تا UltraVNC Viewer باز شود و رمز VNC را بپرسد. اگر Viewer پیدا نشد، آن را نصب کنید یا VNC_VIEWER_PATH را در config تنظیم کنید."));
      }
    } catch (e) { out.innerHTML = ""; out.append(mk("p", "hint err-text", "❌ " + e)); }
  };
}

/* ================= نشانگر هشدار در منو ================= */
async function updateAlertBadge() {
  const b = $("#nav-alerts");
  if (!b) return;
  try { const j = await api("/api/alerts/summary"); b.textContent = j.open; b.hidden = !j.open; } catch (e) { /* بی‌صدا */ }
}

document.addEventListener("DOMContentLoaded", () => {
  [initSchedulesPage, initInventoryPage, initAlertsPage, initCompliancePage, initPackagesPage, initClientOps, initVncBox].forEach(f => f().catch(e => console.error(e)));
  document.addEventListener("click", e => { const b = e.target.closest("[data-vnc]"); if (b) vncQuick(b.dataset.vnc); });
  updateAlertBadge(); setInterval(updateAlertBadge, 60000);
});
