/* کنسول مدیریت ریموت — منطق سمت کلاینت (بدون وابستگی خارجی) */
"use strict";

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];

function toast(msg, isErr = false, ms = 3500) {
  const t = $("#toast");
  if (!t) { alert(msg); return; }
  t.textContent = msg;
  t.classList.toggle("err", isErr);
  t.hidden = false;
  clearTimeout(t._tm);
  t._tm = setTimeout(() => { t.hidden = true; }, ms);
}

async function api(url, body) {
  const opt = { method: body ? "POST" : "GET", headers: { "X-CSRFToken": window.CSRF } };
  if (body) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  const r = await fetch(url, opt);
  let j = {};
  try { j = await r.json(); } catch (e) { /* خروجی غیر JSON */ }
  if (!r.ok) throw (j.error || ("خطای " + r.status));
  return j;
}

function faStatus(s) {
  return { online: "آنلاین", offline: "آفلاین", unknown: "نامشخص", ok: "موفق",
           failed: "ناموفق", running: "در حال اجرا…", pending: "در صف" }[s] || s;
}

/* ===== مودال اجرای تسک (داشبورد) ===== */
const RunModal = {
  targets: [],
  tasks: [],
  execId: null,
  pollTimer: null,

  async open(targets, useAll = false) {
    this.targets = targets;
    this.useAll = useAll;
    if (!this.tasks.length) {
      try { this.tasks = (await api("/api/tasks")).tasks; } catch (e) { return toast(e, true); }
    }
    const sel = $("#run-task");
    sel.innerHTML = "";
    let lastCat = null;
    for (const t of this.tasks) {
      if (t.cat !== lastCat) {
        const og = document.createElement("optgroup"); og.label = t.cat;
        og.dataset.cat = t.cat; sel.appendChild(og); lastCat = t.cat;
      }
      const o = document.createElement("option");
      o.value = t.id; o.textContent = t.name + (t.danger ? " ⚠️" : "");
      sel.lastChild.appendChild(o);
    }
    this.renderTaskParams();
    $("#run-title").textContent = useAll ? "اجرای تسک روی همه‌ی کلاینت‌ها" : "اجرای تسک روی کلاینت‌های انتخاب‌شده";
    $("#run-targets").textContent = useAll
      ? "هدف: همه‌ی کلاینت‌های ثبت‌شده در کنسول"
      : "هدف‌ها (" + targets.length + "): " + targets.slice(0, 12).join("، ") + (targets.length > 12 ? " …" : "");
    $("#run-results").innerHTML = "";
    $("#run-confirm").checked = false;
    this.updateConfirmBox();
    $("#dlg-run").showModal();
  },

  /* تأیید دومرحله‌ای: اجرای روی همه، تسک خطرناک یا بیش از ۱۰ هدف */
  updateConfirmBox() {
    const mode = document.querySelector('input[name=runmode]:checked').value;
    const t = this.selectedTask();
    const need = this.useAll || this.targets.length > 10 || (mode === "task" && t && t.danger);
    $("#run-confirm-box").hidden = !need;
  },

  selectedTask() { return this.tasks.find(t => t.id === $("#run-task").value); },

  renderTaskParams() {
    const t = this.selectedTask();
    $("#run-task-desc").textContent = t ? t.desc : "";
    const box = $("#run-params"); box.innerHTML = "";
    for (const p of (t ? t.params : [])) {
      const lbl = document.createElement("label"); lbl.textContent = p.label;
      const inp = document.createElement("input");
      inp.dataset.key = p.key; inp.value = p.default; inp.dir = "ltr";
      box.appendChild(lbl); box.appendChild(inp);
    }
    this.updateConfirmBox();
  },

  async submit() {
    const mode = document.querySelector('input[name=runmode]:checked').value;
    let payload;
    if (this.useAll) payload = { all: true };
    else payload = { targets: this.targets };
    if (mode === "task") {
      const t = this.selectedTask();
      if (!t) return toast("تسکی انتخاب نشده", true);
      payload.task_id = t.id;
      payload.params = {};
      $$("#run-params input").forEach(i => payload.params[i.dataset.key] = i.value);
    } else {
      payload.command = $("#run-command").value;
      payload.shell = $("#run-shell").value;
      if (!payload.command.trim()) return toast("دستور خالی است", true);
    }
    if (!$("#run-confirm-box").hidden) payload.confirm = $("#run-confirm").checked;
    if (!$("#run-confirm-box").hidden && !payload.confirm)
      return toast("برای این اجرا ابتدا چک‌باکس تأیید را بزنید", true);
    let res;
    try { res = await api("/api/run", payload); }
    catch (e) { return toast(e, true, 6000); }
    this.watch(res.execution_id);
  },

  watch(execId) {
    this.execId = execId;
    const box = $("#run-results");
    box.innerHTML = "<p>⏳ اجرا شده است — نتایج زنده:</p>";
    clearInterval(this.pollTimer);
    const tick = async () => {
      let j;
      try { j = await api("/api/execution/" + execId); } catch (e) { return; }
      const wrap = document.createElement("div");
      for (const t of j.targets) {
        const row = document.createElement("div"); row.className = "res-row";
        const chip = document.createElement("span");
        chip.className = "chip chip-" + (t.status === "ok" ? "online" : t.status === "failed" ? "red" : "gray");
        chip.textContent = faStatus(t.status);
        row.appendChild(chip);
        const h = document.createElement("b"); h.dir = "ltr"; h.textContent = t.hostname;
        row.appendChild(h);
        let diag = null;
        try { diag = t.diag ? JSON.parse(t.diag) : null; } catch (e) {}
        if (diag) {
          const d = document.createElement("span"); d.className = "hint";
          d.textContent = "🛠️ " + diag.title + " — راه‌حل: " + diag.fix;
          row.appendChild(d);
        }
        const text = (t.output || "") + (t.error ? "\n[STDERR]\n" + t.error : "");
        if (t.status === "ok" || t.status === "failed") {
          const det = document.createElement("details");
          const s = document.createElement("summary"); s.textContent = "خروجی";
          const pre = document.createElement("pre"); pre.textContent = text || "(خروجی خالی)";
          det.appendChild(s); det.appendChild(pre); row.appendChild(det);
        }
        wrap.appendChild(row);
      }
      box.innerHTML = "<p>⏳ اجرا #" + execId + " — موفق: " + j.execution.ok +
        " / ناموفق: " + j.execution.failed + " از " + j.execution.total + "</p>";
      box.appendChild(wrap);
      if (j.execution.status !== "running") {
        clearInterval(this.pollTimer);
        const p = document.createElement("p");
        p.textContent = "✅ پایان اجرا — موفق " + j.execution.ok + "، ناموفق " + j.execution.failed;
        box.appendChild(p);
        if (typeof refreshData === "function") refreshData(true);
      }
    };
    tick();
    this.pollTimer = setInterval(tick, 2000);
  },
};

/* ===== داشبورد ===== */
async function refreshData(silent) {
  let j;
  try { j = await api("/api/clients"); } catch (e) { if (!silent) toast(e, true); return; }
  const hosts = new Set(j.clients.map(c => c.hostname));
  const rows = $$("#clients-table tbody tr[data-host]");
  const rowHosts = new Set(rows.map(r => r.dataset.host));
  const same = hosts.size === rowHosts.size && [...hosts].every(h => rowHosts.has(h));
  if (!same) { location.reload(); return; }
  for (const c of j.clients) {
    const tr = $(`#clients-table tbody tr[data-host="${CSS.escape(c.hostname)}"]`);
    if (!tr) continue;
    tr.dataset.status = c.status;
    const chip = tr.querySelector('[data-f=status] .chip');
    if (chip) { chip.className = "chip chip-" + c.status; chip.textContent = faStatus(c.status); }
    const set = (f, v) => { const el = tr.querySelector(`[data-f=${f}]`); if (el) el.innerHTML = v; };
    set("os", c.os || "—");
    set("cpu", c.cpu !== null && c.cpu !== undefined ? c.cpu + "%" : "—");
    set("ram", c.ram_total ? (c.ram_free + " / " + c.ram_total + " GB") : "—");
    set("disk", c.disk_c_total ? c.disk_c_free + " GB" : "—");
    set("av", c.av_name || "—");
    set("seen", c.last_seen || "هرگز");
    const errSpan = tr.querySelector('[data-f=status] .warn');
    if (errSpan) errSpan.remove();
    if (c.last_error) {
      const w = document.createElement("span"); w.className = "warn"; w.title = c.last_error;
      w.textContent = " ⚠️";
      tr.querySelector('[data-f=status]').appendChild(w);
    }
  }
  const on = j.clients.filter(c => c.status === "online").length;
  const el = $("#online-stats");
  if (el) el.textContent = `آنلاین: ${on} از ${j.clients.length}`;
  if (!silent) toast("وضعیت‌ها بروزرسانی شد");
  return j;
}

function applyFilters() {
  const q = ($("#f-search").value || "").toLowerCase();
  const st = $("#f-status").value;
  const ou = $("#f-ou").value;
  for (const tr of $$("#clients-table tbody tr[data-host]")) {
    const text = tr.textContent.toLowerCase();
    const ok = (!q || text.includes(q)) && (!st || tr.dataset.status === st) && (!ou || tr.dataset.ou === ou);
    tr.style.display = ok ? "" : "none";
  }
}

function selectedHosts() { return $$(".row-check:checked").map(c => c.value); }

function updateSelectionBar() {
  const n = selectedHosts().length;
  $("#selectionbar").hidden = n === 0;
  $("#sel-count").textContent = n;
}

function initDashboard() {
  $("#check-all").addEventListener("change", e => {
    $$(".row-check").forEach(c => { c.checked = e.target.checked; });
    updateSelectionBar();
  });
  document.addEventListener("change", e => {
    if (e.target.classList && e.target.classList.contains("row-check")) updateSelectionBar();
  });
  ["f-search", "f-status", "f-ou"].forEach(id =>
    $("#" + id).addEventListener("input", applyFilters));

  $("#btn-refresh-status").addEventListener("click", async () => {
    try { const r = await api("/api/clients/refresh", { all: true });
      toast("بررسی وضعیت " + r.started + " کلاینت شروع شد…"); } catch (e) { toast(e, true); }
  });

  $("#btn-discover").addEventListener("click", async () => {
    try {
      const r = await api("/api/discover", {});
      toast(`کشف انجام شد: ${r.added} کلاینت جدید، ${r.updated} بروزرسانی`);
      refreshData(true);
    } catch (e) { toast("خطای کشف AD: " + e, true, 7000); }
  });

  $("#btn-add-client").addEventListener("click", () => $("#dlg-add").showModal());
  $("#add-confirm").addEventListener("click", async () => {
    const h = $("#add-hostname").value.trim();
    try { await api("/api/clients/add", { hostname: h }); $("#dlg-add").close(); location.reload(); }
    catch (e) { toast(e, true); }
  });

  $("#btn-groups").addEventListener("click", () => { renderGroups(); $("#dlg-groups").showModal(); });
  $("#group-create").addEventListener("click", async () => {
    const name = $("#new-group-name").value.trim();
    try { await api("/api/groups/create", { name }); $("#new-group-name").value = ""; renderGroups(); }
    catch (e) { toast(e, true); }
  });
  $("#btn-assign").addEventListener("click", async () => {
    const gid = $("#assign-group").value;
    if (!gid) return toast("ابتدا گروه را انتخاب کنید", true);
    const hosts = selectedHosts();
    if (!hosts.length) return toast("کلاینتی انتخاب نشده", true);
    try { const r = await api("/api/groups/assign", { group_id: +gid, hostnames: hosts });
      toast(r.assigned + " کلاینت به گروه اضافه شد"); } catch (e) { toast(e, true); }
  });
  $("#btn-delete-selected").addEventListener("click", async () => {
    const hosts = selectedHosts();
    if (!hosts.length || !confirm("حذف " + hosts.length + " کلاینت از کنسول؟")) return;
    try { await api("/api/clients/delete", { hostnames: hosts }); location.reload(); }
    catch (e) { toast(e, true); }
  });

  $("#btn-run-selected").addEventListener("click", () => {
    const hosts = selectedHosts();
    if (!hosts.length) return toast("کلاینتی انتخاب نشده", true);
    RunModal.open(hosts, false);
  });
  $("#btn-run-all").addEventListener("click", () => RunModal.open([], true));

  $("#run-task").addEventListener("change", () => RunModal.renderTaskParams());
  $$("#dlg-run input[name=runmode]").forEach(r => r.addEventListener("change", () => {
    const custom = document.querySelector('input[name=runmode]:checked').value === "custom";
    $("#run-task-box").hidden = custom; $("#run-custom-box").hidden = !custom;
    RunModal.updateConfirmBox();
  }));
  $("#run-submit").addEventListener("click", () => RunModal.submit());

  $$("dialog [data-close]").forEach(b => b.addEventListener("click", () => b.closest("dialog").close()));

  refreshData(true);
  setInterval(() => refreshData(true), 60000);
}

async function renderGroups() {
  let j;
  try { j = await api("/api/clients"); } catch (e) { return toast(e, true); }
  const tb = $("#groups-table tbody"); tb.innerHTML = "";
  for (const g of j.groups) {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td>${g.name}</td><td>${g.hosts.length}</td>`;
    const td = document.createElement("td");
    const b = document.createElement("button"); b.className = "btn btn-sm btn-danger"; b.textContent = "حذف";
    b.addEventListener("click", async () => {
      if (!confirm("حذف گروه " + g.name + "؟")) return;
      try { await api("/api/groups/delete", { group_id: g.id }); renderGroups(); } catch (e) { toast(e, true); }
    });
    td.appendChild(b); tr.appendChild(td); tb.appendChild(tr);
  }
}

/* ===== صفحه‌ی کلاینت ===== */
let currentTask = null;

function runOnClient(payload, btn) {
  const out = $("#output");
  out.textContent = "⏳ در حال اجرا…";
  payload.targets = [window.HOSTNAME];
  api("/api/run", payload).then(res => {
    const tick = async () => {
      let j;
      try { j = await api("/api/execution/" + res.execution_id); } catch (e) { return; }
      const t = j.targets[0];
      if (!t) return;
      let diag = null;
      try { diag = t.diag ? JSON.parse(t.diag) : null; } catch (e) {}
      let text = "";
      if (t.status === "pending" || t.status === "running") {
        out.textContent = "⏳ در حال اجرا روی " + window.HOSTNAME + " …";
      } else {
        text = "$ " + (j.execution.task_name) + "\n" + "─".repeat(60) + "\n";
        if (t.output) text += t.output;
        if (t.error) text += "\n[ERROR]\n" + t.error;
        if (diag) text += "\n\n🛠️ تشخیص: " + diag.title + "\n" + diag.cause + "\nراه‌حل: " + diag.fix;
        if (!t.output && !t.error && !diag) text += "(بدون خروجی — کد خروج " + t.rc + ")";
        out.textContent = text;
        clearInterval(window._clientPoll);
        refreshClientHistory();
      }
    };
    clearInterval(window._clientPoll);
    tick();
    window._clientPoll = setInterval(tick, 1500);
  }).catch(e => { out.textContent = "خطا: " + e; toast(e, true); });
  if (btn) btn.disabled = false;
}

/* بعد از پایان اجرا، جدول «۱۵ اجرای اخیر» را بدون رفرش کل صفحه به‌روز می‌کند */
async function refreshClientHistory() {
  try {
    const html = await (await fetch("/client/" + encodeURIComponent(window.HOSTNAME),
        { credentials: "same-origin" })).text();
    const fresh = new DOMParser().parseFromString(html, "text/html").querySelector("#recent-runs");
    const cur = document.querySelector("#recent-runs");
    if (fresh && cur) cur.innerHTML = fresh.innerHTML;
  } catch (e) {}
}

function initClientPage() {
  const tasks = window.TASKS || {};
  $$(".taskbtn").forEach(btn => btn.addEventListener("click", () => {
    const tid = btn.dataset.task;
    let task = null;
    for (const cat of Object.keys(tasks)) {
      task = (tasks[cat] || []).find(t => t.id === tid) || task;
    }
    if (!task) return;
    currentTask = task;
    if (task.params && task.params.length) {
      $("#params-title").textContent = task.name;
      const box = $("#params-fields"); box.innerHTML = "";
      for (const p of task.params) {
        const lbl = document.createElement("label"); lbl.textContent = p.label;
        const inp = document.createElement("input"); inp.dataset.key = p.key;
        inp.value = p.default; inp.dir = "ltr";
        box.appendChild(lbl); box.appendChild(inp);
      }
      $("#dlg-params").showModal();
    } else {
      runOnClient({ task_id: tid, params: {} });
    }
  }));
  $("#params-run").addEventListener("click", () => {
    const params = {};
    $$("#params-fields input").forEach(i => params[i.dataset.key] = i.value);
    $("#dlg-params").close();
    runOnClient({ task_id: currentTask.id, params });
  });
  $("#custom-run").addEventListener("click", () => {
    const cmd = $("#custom-command").value.trim();
    if (!cmd) return toast("دستور خالی است", true);
    runOnClient({ command: cmd, shell: $("#custom-shell").value });
  });
  $("#btn-refresh-info").addEventListener("click", async () => {
    try {
      await api("/api/clients/refresh", { hostnames: [window.HOSTNAME] });
      toast("درخواست بروزرسانی ارسال شد؛ چند لحظه بعد صفحه رفرش می‌شود…");
      setTimeout(() => location.reload(), 6000);
    } catch (e) { toast(e, true); }
  });
  $$("dialog [data-close]").forEach(b => b.addEventListener("click", () => b.closest("dialog").close()));
}

/* ===== ترمینال PowerShell (صفحه‌ی کلاینت) ===== */
function initTerminal() {
  const term = $("#term");
  if (!term) return;
  const screen = $("#term-screen"), input = $("#term-input"), promptEl = $("#term-prompt");
  const host = window.HOSTNAME;
  const HKEY = "dcc-term-hist:" + host;
  let history = [];
  try { history = JSON.parse(sessionStorage.getItem(HKEY) || "[]"); } catch (e) {}
  let hIdx = history.length, draft = "";
  let cwd = "";            // پوشه‌ی جاری نشست — با هر دستور به سرور فرستاده می‌شود
  let busy = false, completing = false, comp = null;

  const scrollDown = () => { term.scrollTop = term.scrollHeight; };
  function line(text, cls) {
    const d = document.createElement("div");
    d.className = "t-line" + (cls ? " " + cls : "");
    d.textContent = text;          // textContent: خروجی کلاینت هرگز HTML تفسیر نمی‌شود
    screen.appendChild(d);
    scrollDown();
    return d;
  }
  const setPrompt = p => { promptEl.textContent = p; };
  const fit = () => { input.style.height = "auto"; input.style.height = input.scrollHeight + "px"; };
  const caretEnd = () => { const n = input.value.length; input.setSelectionRange(n, n); };
  function setBusy(b) { busy = b; input.disabled = b; if (!b) input.focus(); scrollDown(); }
  function remember(cmd) {
    if (history[history.length - 1] !== cmd) history.push(cmd);
    if (history.length > 200) history = history.slice(-200);
    try { sessionStorage.setItem(HKEY, JSON.stringify(history)); } catch (e) {}
    hIdx = history.length; draft = "";
  }

  async function send(command) {
    const wait = line("… running", "t-wait");
    try { return await api("/api/term/exec", { host, command, cwd }); }
    catch (e) { line(String(e), "t-err"); return null; }
    finally { wait.remove(); }
  }

  function show(r) {
    if (r.output) line(r.output);
    if (r.error) line(r.error, "t-err");
    if (r.diag) {
      try { const d = JSON.parse(r.diag);
        line("🛠️ " + d.title + " — " + d.cause + "\nراه‌حل: " + d.fix, "t-diag"); } catch (e) {}
    }
    if (r.cut_short) line("(execution ended early; current directory unchanged)", "t-dim");
    if (typeof r.cwd === "string") cwd = r.cwd;
    setPrompt(r.prompt || "PS> ");
  }

  async function start(withBanner) {
    setBusy(true);
    if (withBanner) {
      line("Windows PowerShell\nCopyright (C) Microsoft Corporation. All rights reserved.\n\n" +
           "Try the new cross-platform PowerShell https://aka.ms/pscore6\n");
    }
    const r = await send("");        // دستور خالی: فقط پوشه‌ی شروع و مشخصات را می‌گیرد
    if (r) {
      show(r);
      const i = r.info || {};
      if (i.host) line("Connected to " + i.host + " as " + i.who + " (PowerShell " + i.ps + ")\n", "t-dim");
    }
    setBusy(false);
  }

  async function submit() {
    const cmd = input.value, t = cmd.trim(), low = t.toLowerCase();
    line(promptEl.textContent + cmd, "t-cmd");
    input.value = ""; fit(); comp = null;
    if (!t) return;
    remember(cmd);
    if (low === "cls" || low === "clear" || low === "clear-host") { screen.innerHTML = ""; return; }
    if (low === "exit") { cwd = ""; setPrompt("PS> "); line("session closed — starting a fresh one", "t-dim"); await start(false); return; }
    setBusy(true);
    const r = await send(cmd);
    if (r) show(r);
    setBusy(false);
  }

  /* Tab: تکمیل با موتور خود PowerShell؛ Tab بعدی بین گزینه‌ها می‌چرخد، Shift+Tab برعکس */
  function applyComp() {
    const it = comp.items[comp.idx];
    const v = comp.base.slice(0, comp.start) + it + comp.base.slice(comp.start + comp.len);
    input.value = v; comp.value = v; fit();
    const pos = comp.start + it.length; input.setSelectionRange(pos, pos);
  }
  async function tab(back) {
    if (completing) return;
    if (comp && comp.value === input.value && comp.items.length > 1) {
      comp.idx = (comp.idx + (back ? -1 : 1) + comp.items.length) % comp.items.length;
      return applyComp();
    }
    const sent = input.value, pos = input.selectionStart;
    if (!sent.trim()) return;
    completing = true; input.style.opacity = ".6";
    let r;
    try { r = await api("/api/term/complete", { host, line: sent, cursor: pos, cwd }); }
    catch (e) { r = null; toast(e, true); }
    completing = false; input.style.opacity = "";
    if (!r || !r.items || !r.items.length || input.value !== sent) return;  // کاربر در این فاصله چیزی تایپ کرده
    comp = { items: r.items, start: r.start, len: r.len, base: sent, idx: 0, value: "" };
    applyComp();
  }

  input.addEventListener("input", fit);
  input.addEventListener("keydown", async e => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); return submit(); }
    if (e.key === "Tab") { e.preventDefault(); return tab(e.shiftKey); }
    if (e.key === "ArrowUp" && !input.value.includes("\n")) {
      e.preventDefault();
      if (hIdx > 0) { if (hIdx === history.length) draft = input.value; hIdx--; input.value = history[hIdx]; fit(); caretEnd(); }
      return;
    }
    if (e.key === "ArrowDown" && !input.value.includes("\n")) {
      e.preventDefault();
      if (hIdx < history.length) { hIdx++; input.value = hIdx === history.length ? draft : history[hIdx]; fit(); caretEnd(); }
      return;
    }
    if (e.ctrlKey && (e.key === "l" || e.key === "L")) { e.preventDefault(); screen.innerHTML = ""; return; }
    if (e.ctrlKey && (e.key === "c" || e.key === "C") && input.selectionStart === input.selectionEnd) {
      e.preventDefault();
      line(promptEl.textContent + input.value + "^C", "t-cmd");
      input.value = ""; fit(); comp = null;
    }
  });
  term.addEventListener("click", () => { if (!String(window.getSelection())) input.focus(); });
  $("#term-clear").addEventListener("click", () => { screen.innerHTML = ""; input.focus(); });
  $("#term-reset").addEventListener("click", async () => {
    if (busy) return;
    cwd = ""; line("── new session ──", "t-dim"); await start(false);
  });

  start(true);
}

/* ===== صفحه‌ی مدیریت تسک‌های آماده ===== */
function initTasksPage() {
  const root = $("#tasks-root");
  if (!root) return;
  let data = { tasks: [], categories: [], is_admin: false };
  const filter = { q: "", cat: "", flag: "" };
  const dlg = $("#dlg-task");
  let editingId = "";
  let clientsLoaded = false;

  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  };
  const chip = (text, cls) => el("span", "chip " + cls, text);

  async function load() {
    try { data = await api("/api/tasks/all"); } catch (e) { return toast(e, true); }
    $$(".admin-only").forEach(x => { x.hidden = !data.is_admin; });
    $("#task-new").hidden = !data.is_admin;
    const sel = $("#tf-cat"), keep = sel.value;
    sel.innerHTML = '<option value="">همه‌ی دسته‌ها</option>';
    data.categories.forEach(c => { const o = el("option", "", c); o.value = c; sel.appendChild(o); });
    sel.value = keep;
    const dl = $("#te-cats"); dl.innerHTML = "";
    data.categories.forEach(c => { const o = document.createElement("option"); o.value = c; dl.appendChild(o); });
    render();
  }

  function matches(t) {
    if (t.hidden && !data.is_admin) return false;
    const q = filter.q.trim().toLowerCase();
    if (q && !(t.name + " " + t.desc + " " + t.id + " " + t.cmd).toLowerCase().includes(q)) return false;
    if (filter.cat && t.cat !== filter.cat) return false;
    if (filter.flag === "danger" && !t.danger) return false;
    if (filter.flag === "modified" && !t.modified) return false;
    if (filter.flag === "custom" && t.builtin) return false;
    if (filter.flag === "hidden" && !t.hidden) return false;
    return true;
  }

  function render() {
    const box = $("#tasks-list");
    box.innerHTML = "";
    let shown = 0;
    for (const cat of data.categories) {
      const items = data.tasks.filter(t => t.cat === cat && matches(t));
      if (!items.length) continue;
      shown += items.length;
      box.appendChild(el("h2", "task-cat", cat + " (" + items.length + ")"));
      items.forEach(t => box.appendChild(taskRow(t)));
    }
    $("#tf-count").textContent = shown + " تسک";
    if (!shown) box.appendChild(el("p", "empty", "تسکی با این فیلتر پیدا نشد."));
  }

  function taskRow(t) {
    const row = el("div", "task-row" + (t.hidden ? " is-hidden" : ""));
    const head = el("div", "task-head");
    head.appendChild(el("b", "task-name", t.name));
    if (t.danger) head.appendChild(chip("⚠️ حساس", "chip-red"));
    head.appendChild(chip(t.shell === "cmd" ? "CMD" : "PowerShell", "chip-gray"));
    if (!t.builtin) head.appendChild(chip("سفارشی", "chip-online"));
    if (t.modified) head.appendChild(chip("ویرایش‌شده", "chip-pending"));
    if (t.hidden) head.appendChild(chip("مخفی", "chip-gray"));
    if (t.params.length) head.appendChild(chip(t.params.length + " پارامتر", "chip-gray"));
    row.appendChild(head);
    if (t.desc) row.appendChild(el("div", "task-desc", t.desc));

    const pre = el("pre", "task-cmd");
    pre.dir = "ltr"; pre.hidden = true;
    pre.textContent = t.cmd;
    const acts = el("div", "task-actions");
    const bShow = el("button", "btn btn-sm", "👁 نمایش دستور");
    bShow.onclick = () => { pre.hidden = !pre.hidden; bShow.textContent = pre.hidden ? "👁 نمایش دستور" : "🙈 بستن دستور"; };
    acts.appendChild(bShow);
    if (data.is_admin) {
      const add = (label, fn, cls) => { const b = el("button", "btn btn-sm " + (cls || ""), label); b.onclick = fn; acts.appendChild(b); };
      add("✏️ ویرایش", () => openEditor(t));
      add("⧉ کپی", () => openEditor(t, true));
      add(t.hidden ? "نمایش در لیست" : "مخفی‌کردن", () => act("/api/tasks/hide", { id: t.id, hidden: !t.hidden }));
      if (t.builtin && t.modified) add("↺ بازگردانی پیش‌فرض", () => { if (confirm("تسک به نسخه‌ی اصلی برگردد؟ ویرایش‌های شما از بین می‌رود.")) act("/api/tasks/reset", { id: t.id }); });
      if (!t.builtin) add("🗑 حذف", () => { if (confirm("این تسک سفارشی برای همیشه حذف شود؟")) act("/api/tasks/delete", { id: t.id }); }, "btn-danger");
    }
    row.appendChild(acts);
    row.appendChild(pre);
    return row;
  }

  async function act(url, body) {
    try { await api(url, body); toast("انجام شد"); await load(); } catch (e) { toast(e, true); }
  }

  /* ---------- ویرایشگر ---------- */
  function paramRow(p) {
    p = p || {};
    const tr = document.createElement("tr");
    const cell = (child) => { const td = document.createElement("td"); td.appendChild(child); tr.appendChild(td); return child; };
    const inp = (cls, val, ltr, ph) => { const i = el("input"); i.type = "text"; i.className = cls; i.value = val || ""; if (ltr) i.dir = "ltr"; if (ph) i.placeholder = ph; return i; };
    const k = cell(inp("pk", p.key, true, "KEY"));
    k.addEventListener("input", () => { k.value = k.value.toUpperCase().replace(/[^A-Z0-9_]/g, ""); });
    cell(inp("pl", p.label, false, "برچسب برای کاربر"));
    cell(inp("pd", p.default, false));
    cell(inp("pp", p.pattern, true, "مثال: \\d{1,5}"));
    const req = el("input"); req.type = "checkbox"; req.className = "pr"; req.checked = !!p.required; cell(req);
    const del = el("button", "btn btn-sm", "✕"); del.type = "button"; del.onclick = () => tr.remove(); cell(del);
    $("#te-params tbody").appendChild(tr);
  }

  function fill(t) {
    $("#te-name").value = t.name || "";
    $("#te-cat").value = t.cat || "";
    $("#te-shell").value = t.shell || "powershell";
    $("#te-timeout").value = t.timeout || 0;
    $("#te-desc").value = t.desc || "";
    $("#te-danger").checked = !!t.danger;
    $("#te-cmd").value = t.cmd || "";
    $("#te-params tbody").innerHTML = "";
    (t.params || []).forEach(paramRow);
  }

  function collect() {
    const params = $$("#te-params tbody tr").map(tr => ({
      key: $(".pk", tr).value.trim(), label: $(".pl", tr).value.trim(),
      default: $(".pd", tr).value, pattern: $(".pp", tr).value.trim(), required: $(".pr", tr).checked,
    }));
    return {
      id: editingId, name: $("#te-name").value, cat: $("#te-cat").value, shell: $("#te-shell").value,
      timeout: $("#te-timeout").value, desc: $("#te-desc").value, danger: $("#te-danger").checked,
      cmd: $("#te-cmd").value, params,
    };
  }

  async function ensureClients() {
    if (clientsLoaded) return;
    try {
      const j = await api("/api/clients");
      const sel = $("#te-host"); sel.innerHTML = "";
      j.clients.forEach(c => { const o = el("option", "", c.hostname + (c.status === "online" ? "  🟢" : "")); o.value = c.hostname; sel.appendChild(o); });
      clientsLoaded = true;
    } catch (e) { toast(e, true); }
  }

  async function openEditor(t, asCopy) {
    editingId = (t && !asCopy) ? t.id : "";
    $("#te-title").textContent = !t ? "تسک جدید" : asCopy ? "کپی از «" + t.name + "»" : "ویرایش: " + t.name;
    fill(t ? (asCopy ? Object.assign({}, t, { name: t.name + " (کپی)", cat: t.cat }) : t)
           : { shell: "powershell", cat: "سفارشی", cmd: "", params: [] });
    $("#te-out").hidden = true; $("#te-msg").textContent = "";
    $("#te-versions-box").hidden = true;
    ensureClients();
    if (editingId) {
      try {
        const v = (await api("/api/tasks/history", { id: editingId })).versions;
        if (v.length) {
          const sel = $("#te-versions"); sel.innerHTML = "";
          v.forEach((x, i) => { const o = el("option", "", x.label); o.value = i; sel.appendChild(o); });
          sel._versions = v;
          $("#te-versions-box").hidden = false;
        }
      } catch (e) { /* تاریخچه اختیاری است */ }
    }
    dlg.showModal();
  }

  $("#te-loadver").onclick = () => {
    const sel = $("#te-versions");
    const v = sel._versions && sel._versions[+sel.value];
    if (v) { fill(v.task); $("#te-msg").textContent = "نسخه بارگذاری شد؛ برای اعمال، «ذخیره» را بزنید."; }
  };

  $("#te-save").onclick = async () => {
    try {
      const r = await api("/api/tasks/save", collect());
      toast("ذخیره شد" + (r.warnings && r.warnings.length ? " — " + r.warnings.join("؛ ") : ""));
      dlg.close(); await load();
    } catch (e) { $("#te-msg").textContent = "❌ " + e; $("#te-msg").className = "hint err-text"; }
  };
  $("#te-cancel").onclick = () => dlg.close();
  $("#te-addparam").onclick = () => paramRow({});
  $("#task-new").onclick = () => openEditor(null);

  $("#te-test").onclick = async () => {
    const btn = $("#te-test"), out = $("#te-out");
    const task = collect();
    const values = {}; task.params.forEach(p => { values[p.key] = p.default; });
    btn.disabled = true; out.hidden = false; out.textContent = "… در حال اجرا روی " + $("#te-host").value;
    try {
      const r = await api("/api/tasks/test", { host: $("#te-host").value, task, values });
      let txt = r.output || "";
      if (r.error) txt += (txt ? "\n" : "") + "[stderr]\n" + r.error;
      if (r.diag) { try { const d = JSON.parse(r.diag); txt += "\n🛠 " + d.title + " — " + d.fix; } catch (e) { /* ignore */ } }
      out.textContent = txt || "(بدون خروجی) rc=" + r.rc;
    } catch (e) { out.textContent = "❌ " + e; }
    btn.disabled = false;
  };

  $("#te-cmd").addEventListener("keydown", e => {
    if (e.key === "Tab") {
      e.preventDefault();
      const t = e.target, s = t.selectionStart;
      t.setRangeText("  ", s, t.selectionEnd, "end");
    }
  });

  $("#tf-q").addEventListener("input", e => { filter.q = e.target.value; render(); });
  $("#tf-cat").addEventListener("change", e => { filter.cat = e.target.value; render(); });
  $("#tf-flag").addEventListener("change", e => { filter.flag = e.target.value; render(); });
  load();
}

/* ===== صفحه‌ی جزئیات اجرا (رفرش زنده) ===== */
function pollExecutionPage(execId) {
  const tick = async () => {
    let j;
    try { j = await api("/api/execution/" + execId); } catch (e) { return; }
    if (j.execution.status !== "running") { location.reload(); return; }
    const trs = $$("#targets-table tbody tr[data-host]");
    for (const tr of trs) {
      const t = j.targets.find(x => x.hostname === tr.dataset.host);
      if (!t) continue;
      const cell = tr.querySelector('[data-f=status]');
      if (cell && t.status !== "ok" && t.status !== "failed") cell.innerHTML = '<span class="chip chip-gray">' + faStatus(t.status) + "</span>";
    }
  };
  setInterval(tick, 2000);
}

/* ===== راه‌اندازی ===== */
document.addEventListener("DOMContentLoaded", () => {
  if ($("#clients-table")) initDashboard();
  if (window.HOSTNAME) { initClientPage(); initTerminal(); }
  if ($("#tasks-root")) initTasksPage();
});
