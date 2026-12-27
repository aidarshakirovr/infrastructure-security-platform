(() => {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmtDate = (iso) => {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return d.toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
    } catch { return iso; }
  };

  let cachedServers = [];

  // API-токен для операций записи хранится только в sessionStorage текущей вкладки.
  const TOKEN_KEY = "isp_api_token";
  const getToken = () => { try { return sessionStorage.getItem(TOKEN_KEY) || ""; } catch { return ""; } };
  const setToken = (t) => { try { if (t) sessionStorage.setItem(TOKEN_KEY, t); else sessionStorage.removeItem(TOKEN_KEY); } catch {} };

  function askToken(message) {
    const entered = window.prompt(message || "Введите API-токен (ISP_API_TOKEN) для операций записи:", "");
    if (entered === null) return null;
    const t = entered.trim();
    setToken(t);
    updateTokenButton();
    return t;
  }

  function updateTokenButton() {
    const b = $("btn-token");
    if (b) b.textContent = getToken() ? "API-токен: задан" : "API-токен";
  }

  async function readError(res) {
    let detail = res.statusText;
    try { const j = await res.json(); detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail || j); } catch {}
    return detail;
  }

  async function api(path, opts = {}) {
    const method = (opts.method || "GET").toUpperCase();
    const isWrite = !["GET", "HEAD", "OPTIONS"].includes(method);
    const send = () => {
      const headers = Object.assign({}, opts.headers || {});
      const token = getToken();
      if (isWrite && token) headers["X-API-Token"] = token;
      return fetch(path, Object.assign({}, opts, { headers }));
    };
    let res = await send();
    if (isWrite && res.status === 401) {
      const t = askToken("Для операции записи нужен API-токен. Введите ISP_API_TOKEN:");
      if (t) res = await send();
    }
    if (!res.ok) throw new Error(await readError(res));
    return res.json();
  }

  if ($("btn-token")) {
    $("btn-token").addEventListener("click", () => {
      if (getToken() && window.confirm("API-токен задан. Очистить его? (Отмена — ввести другой)")) {
        setToken("");
        updateTokenButton();
        return;
      }
      askToken();
    });
    updateTokenButton();
  }

  function switchTab(name) {
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === "tab-" + name));
    if (name === "findings") loadFindings();
    if (name === "drift") loadDrift();
    if (name === "exceptions") loadExceptions();
    if (name === "catalog") loadCatalog();
  }

  document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  document.querySelectorAll("[data-jump]").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.jump)));
  $("btn-refresh").addEventListener("click", () => refreshAll());

  async function loadOverview() {
    const [stats, servers] = await Promise.all([api("/api/v1/dashboard/stats"), api("/api/v1/servers")]);
    cachedServers = servers;

    $("kpi-servers").textContent = stats.servers_count;
    $("kpi-scans-sub").textContent = "Сканов в истории: " + stats.total_scans;
    $("kpi-checks").textContent = stats.checks_count;
    $("kpi-compliance").textContent = stats.compliance_pct + "%";
    $("kpi-compliance-bar").style.width = stats.compliance_pct + "%";
    $("kpi-critical").textContent = stats.critical_findings;
    $("kpi-remediated").textContent = stats.remediated_findings;
    $("kpi-expired-exc").textContent = stats.expired_exceptions;
    $("kpi-active-exc-sub").textContent = "Действующих исключений: " + stats.active_exceptions;

    $("demo-badge").classList.toggle("hidden", !stats.has_demo_data);
    $("empty-state").classList.toggle("hidden", stats.servers_count > 0);

    // Severity bars
    const sevOrder = [
      ["critical", "Critical", "var(--critical)"],
      ["high", "High", "var(--high)"],
      ["medium", "Medium", "var(--medium)"],
      ["low", "Low", "var(--low)"],
    ];
    const maxSev = Math.max(1, ...sevOrder.map(([k]) => stats.open_findings_by_severity[k] || 0));
    $("severity-bars").innerHTML = sevOrder
      .map(([k, label, color]) => {
        const val = stats.open_findings_by_severity[k] || 0;
        const pct = Math.round((val / maxSev) * 100);
        return `<div class="bar-row">
          <span><span class="sev sev-${k}">${label}</span></span>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${color}"></div></div>
          <span class="bar-val">${val}</span>
        </div>`;
      })
      .join("");

    // Category compliance bars (lowest 8)
    const cats = (stats.category_compliance || []).slice(0, 8);
    $("category-bars").innerHTML = cats.length
      ? cats
          .map((c) => {
            const color = c.compliance_pct >= 85 ? "var(--ok)" : c.compliance_pct >= 65 ? "var(--warn)" : "var(--critical)";
            return `<div class="bar-row">
              <span>${esc(c.category)}</span>
              <div class="bar-track"><div class="bar-fill" style="width:${c.compliance_pct}%;background:${color}"></div></div>
              <span class="bar-val">${c.compliance_pct}%</span>
            </div>`;
          })
          .join("")
      : '<p class="muted">Нет данных по категориям.</p>';

    // Top failing checks
    $("top-failing-body").innerHTML = (stats.top_failing_checks || []).slice(0, 6).length
      ? stats.top_failing_checks
          .slice(0, 6)
          .map(
            (c) => `<tr>
              <td><code>${esc(c.check_id)}</code></td>
              <td>${esc(c.title)}</td>
              <td><span class="sev sev-${esc(c.severity)}">${esc(c.severity)}</span></td>
              <td><strong>${c.affected_servers}</strong></td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="4" class="muted">Открытых нарушений нет.</td></tr>';

    // Recent drift
    const driftLabels = { improved: "Улучшение", regressed: "Ухудшение", config_changed: "Конфиг изменён", added: "Добавлено", removed: "Удалено" };
    $("recent-drift-body").innerHTML = (stats.recent_drift || []).slice(0, 6).length
      ? stats.recent_drift
          .slice(0, 6)
          .map(
            (d) => `<tr>
              <td>${esc(d.hostname)}</td>
              <td><code>${esc(d.check_id)}</code></td>
              <td><span class="st st-${esc(d.change_type)}">${driftLabels[d.change_type] || esc(d.change_type)}</span> <span class="muted">${esc(d.old_status || "")}→${esc(d.new_status || "")}</span></td>
              <td class="muted">${fmtDate(d.detected_at)}</td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="4" class="muted">Изменений между сканами пока не зафиксировано.</td></tr>';

    // Overview servers table & selects
    populateServerSelects(servers);
    renderServerTables(servers);
  }

  function populateServerSelects(servers) {
    const opts = servers.map((s) => `<option value="${s.id}">${esc(s.hostname)} (${esc(s.environment)})</option>`).join("");
    const curF = $("filter-server").value;
    $("filter-server").innerHTML = '<option value="">Все серверы</option>' + opts;
    $("filter-server").value = curF;
    const curE = $("exc-server").value;
    $("exc-server").innerHTML = '<option value="">Глобально (все серверы)</option>' + opts;
    $("exc-server").value = curE;
  }

  function fmtDelta(d) {
    if (d === null || d === undefined) return '<span class="delta-zero">—</span>';
    if (d > 0) return `<span class="delta-pos">+${d}%</span>`;
    if (d < 0) return `<span class="delta-neg">${d}%</span>`;
    return '<span class="delta-zero">0%</span>';
  }

  function renderServerTables(servers) {
    $("servers-count-label").textContent = "Всего: " + servers.length;
    $("overview-servers-body").innerHTML = servers.length
      ? servers
          .map(
            (s) => `<tr>
              <td><strong>${esc(s.hostname)}</strong></td>
              <td><span class="muted">${esc(s.environment)} · ${esc(s.role)}</span></td>
              <td><strong>${s.effective_score ?? "—"}%</strong></td>
              <td>${fmtDelta(s.score_delta)}</td>
              <td>${s.critical_open > 0 ? `<span class="sev sev-critical">${s.critical_open}</span>` : "0"}</td>
              <td>${s.high_open > 0 ? `<span class="sev sev-high">${s.high_open}</span>` : "0"}</td>
              <td class="muted">${s.medium_open} / ${s.low_open}</td>
              <td>${s.waived_count}</td>
              <td class="muted">${fmtDate(s.latest_scanned_at)}</td>
              <td><button class="btn btn-secondary btn-xs" data-history-id="${s.id}" data-history-name="${esc(s.hostname)}">История</button></td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="10" class="muted">Нет серверов.</td></tr>';

    $("servers-list-body").innerHTML = servers.length
      ? servers
          .map(
            (s) => `<tr class="clickable-row" data-history-id="${s.id}" data-history-name="${esc(s.hostname)}">
              <td><strong>${esc(s.hostname)}</strong><div class="muted">${esc(s.os_name)}</div></td>
              <td class="muted">${esc(s.environment)}</td>
              <td><strong>${s.effective_score ?? "—"}%</strong> ${fmtDelta(s.score_delta)}</td>
              <td>${s.critical_open + s.high_open + s.medium_open + s.low_open}</td>
              <td>${s.scans_count}</td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="5" class="muted">Нет серверов.</td></tr>';

    document.querySelectorAll("[data-history-id]").forEach((el) => {
      el.addEventListener("click", () => {
        const id = el.getAttribute("data-history-id");
        const name = el.getAttribute("data-history-name");
        switchTab("servers");
        loadServerHistory(id, name);
      });
    });
  }

  async function loadServerHistory(serverId, hostname) {
    $("history-title").textContent = "История проверок: " + hostname;
    $("history-subtitle").textContent = "Загрузка...";
    const scans = await api(`/api/v1/servers/${serverId}/history`);
    $("history-subtitle").textContent = "Всего сканов: " + scans.length;
    if (!scans.length) {
      $("history-content").innerHTML = '<p class="muted">Сканов пока нет.</p>';
      return;
    }
    $("history-content").innerHTML = `<div class="table-wrap"><table class="table compact">
      <thead><tr><th>Дата</th><th>Оценка</th><th>PASS / FAIL / WARN</th><th>Дрейф</th></tr></thead>
      <tbody>${scans
        .map((sc) => {
          const dr = sc.drift_summary || {};
          const drText =
            (dr.improved ? `<span class="delta-pos">+${dr.improved} улучш.</span> ` : "") +
            (dr.regressed ? `<span class="delta-neg">-${dr.regressed} ухудш.</span> ` : "") +
            (dr.config_changed ? `<span class="muted">${dr.config_changed} конф.</span>` : "");
          return `<tr>
            <td>${fmtDate(sc.scanned_at)}</td>
            <td><strong>${sc.effective_score}%</strong> <span class="muted">(raw ${sc.raw_score}%)</span></td>
            <td>${sc.pass_count} / <span class="delta-neg">${sc.fail_count}</span> / ${sc.warn_count}</td>
            <td>${drText || '<span class="muted">базовый скан</span>'}</td>
          </tr>`;
        })
        .join("")}</tbody></table></div>`;
  }

  async function loadFindings() {
    const params = new URLSearchParams();
    const srv = $("filter-server").value;
    const sev = $("filter-severity").value;
    const st = $("filter-status").value;
    const q = $("filter-search").value.trim();
    if (srv) params.set("server_id", srv);
    if (sev) params.set("severity", sev);
    if (st === "open") {
      params.set("only_open", "true");
    } else if (st === "all") {
      params.set("only_open", "false");
    } else {
      params.set("only_open", "false");
      params.set("status", st);
    }
    if (q) params.set("search", q);

    const rows = await api("/api/v1/findings?" + params.toString());
    $("findings-count-label").textContent = "Показано: " + rows.length;
    $("findings-body").innerHTML = rows.length
      ? rows
          .map(
            (f) => `<tr>
              <td><strong>${esc(f.hostname)}</strong></td>
              <td><code>${esc(f.check_id)}</code> · ${esc(f.title)}<div class="muted">CIS ${esc(f.cis || "—")} · ${esc(f.category)}</div></td>
              <td><span class="sev sev-${esc(f.severity)}">${esc(f.severity)}</span></td>
              <td><span class="st st-${esc(f.effective_status)}">${esc(f.effective_status)}</span></td>
              <td>
                <div><strong>Факт:</strong> ${esc(f.found)}</div>
                ${f.remediation ? `<div class="remediation-box"><strong>Рекомендация:</strong> ${esc(f.remediation)}</div>` : ""}
              </td>
              <td>
                ${f.effective_status === "FAIL" || f.effective_status === "WARN"
                  ? `<button class="btn btn-secondary btn-xs" data-waive-srv="${f.server_id}" data-waive-chk="${esc(f.check_id)}">Исключение</button>`
                  : '<span class="muted">—</span>'}
              </td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="6" class="muted">По заданным фильтрам нарушений не найдено.</td></tr>';

    document.querySelectorAll("[data-waive-chk]").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("exc-server").value = btn.getAttribute("data-waive-srv") || "";
        $("exc-check-id").value = btn.getAttribute("data-waive-chk") || "";
        switchTab("exceptions");
      });
    });
  }

  $("btn-apply-findings").addEventListener("click", loadFindings);

  async function loadDrift() {
    const params = new URLSearchParams();
    const ct = $("drift-filter-type").value;
    if (ct) params.set("change_type", ct);
    const rows = await api("/api/v1/drift?" + params.toString());
    const labels = { improved: "Улучшение", regressed: "Ухудшение", config_changed: "Конфиг изменён", added: "Добавлено", removed: "Удалено" };
    $("drift-body").innerHTML = rows.length
      ? rows
          .map(
            (d) => `<tr>
              <td class="muted">${fmtDate(d.detected_at)}</td>
              <td><strong>${esc(d.hostname)}</strong></td>
              <td><code>${esc(d.check_id)}</code> ${esc(d.title)}</td>
              <td><span class="st st-${esc(d.change_type)}">${labels[d.change_type] || esc(d.change_type)}</span></td>
              <td>${esc(d.old_status || "—")} → <strong>${esc(d.new_status || "—")}</strong></td>
              <td class="muted">${esc(d.old_found)} → ${esc(d.new_found)}</td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="6" class="muted">Событий дрейфа не найдено.</td></tr>';
  }
  $("btn-apply-drift").addEventListener("click", loadDrift);

  async function loadExceptions() {
    const params = new URLSearchParams();
    const st = $("exc-filter-state").value;
    if (st) params.set("state", st);
    const rows = await api("/api/v1/exceptions?" + params.toString());
    const stLabels = { active: "Действует", expired: "Просрочено", revoked: "Отозвано" };
    $("exceptions-body").innerHTML = rows.length
      ? rows
          .map(
            (e) => `<tr>
              <td>${e.hostname ? `<strong>${esc(e.hostname)}</strong>` : "<em>Глобально</em>"}</td>
              <td><code>${esc(e.check_id)}</code></td>
              <td>${esc(e.reason)}${e.ticket_ref ? `<div class="muted">Тикет: ${esc(e.ticket_ref)}</div>` : ""}</td>
              <td>${esc(e.approved_by)}</td>
              <td class="muted">${fmtDate(e.expires_at)}</td>
              <td><span class="st st-${esc(e.effective_state)}">${stLabels[e.effective_state] || esc(e.effective_state)}</span></td>
              <td>${e.effective_state !== "revoked" ? `<button class="btn btn-secondary btn-xs" data-revoke="${e.id}">Отозвать</button>` : ""}</td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="7" class="muted">Исключений нет.</td></tr>';

    document.querySelectorAll("[data-revoke]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await api("/api/v1/exceptions/" + btn.getAttribute("data-revoke"), { method: "DELETE" });
        await Promise.all([loadExceptions(), loadOverview()]);
      });
    });
  }
  $("btn-apply-exc").addEventListener("click", loadExceptions);

  $("form-exception").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const msg = $("exc-msg");
    msg.textContent = "";
    msg.className = "form-msg";
    try {
      const serverVal = $("exc-server").value;
      const body = {
        server_id: serverVal ? Number(serverVal) : null,
        check_id: $("exc-check-id").value.trim(),
        reason: $("exc-reason").value.trim(),
        approved_by: $("exc-approved-by").value.trim(),
        ticket_ref: $("exc-ticket").value.trim() || null,
        expires_at: new Date($("exc-expires").value).toISOString(),
      };
      await api("/api/v1/exceptions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      msg.textContent = "Исключение создано и учтено в расчёте соответствия.";
      msg.classList.add("ok");
      $("form-exception").reset();
      setDefaultExpiry();
      await Promise.all([loadExceptions(), loadOverview()]);
    } catch (err) {
      msg.textContent = "Ошибка: " + err.message;
      msg.classList.add("err");
    }
  });

  async function loadCatalog() {
    const params = new URLSearchParams();
    const sev = $("cat-filter-sev").value;
    const q = $("cat-filter-search").value.trim();
    if (sev) params.set("severity", sev);
    if (q) params.set("search", q);
    const items = await api("/api/v1/catalog?" + params.toString());
    $("catalog-count-label").textContent = "Проверок: " + items.length;
    $("catalog-body").innerHTML = items
      .map(
        (c) => `<tr>
          <td><code>${esc(c.id)}</code></td>
          <td>${esc(c.category)}</td>
          <td>${esc(c.cis || "—")}</td>
          <td><span class="sev sev-${esc(c.severity)}">${esc(c.severity)}</span></td>
          <td><strong>${esc(c.title)}</strong>${c.rationale ? `<div class="muted">${esc(c.rationale)}</div>` : ""}</td>
          <td class="muted">${esc((c.mitre || []).join(", "))}</td>
        </tr>`
      )
      .join("");
  }
  $("btn-apply-cat").addEventListener("click", loadCatalog);

  $("form-run-scan").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const msg = $("run-msg");
    msg.textContent = "Выполняется аудит...";
    msg.className = "form-msg";
    try {
      const res = await api("/api/v1/scans/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          root: $("run-root").value.trim(),
          hostname_override: $("run-hostname").value.trim() || null,
          environment: $("run-env").value.trim() || "production",
          role: $("run-role").value.trim() || "linux-server",
        }),
      });
      msg.textContent = `Готово: ${res.hostname}, оценка ${res.effective_score}% (PASS: ${res.pass_count}, FAIL: ${res.fail_count}).`;
      msg.classList.add("ok");
      await loadOverview();
    } catch (err) {
      msg.textContent = "Ошибка: " + err.message;
      msg.classList.add("err");
    }
  });

  $("form-ingest").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const msg = $("ingest-msg");
    msg.textContent = "Загрузка...";
    msg.className = "form-msg";
    try {
      const file = $("ingest-file").files[0];
      const text = await file.text();
      const report = JSON.parse(text);
      const res = await api("/api/v1/scans/ingest", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          report,
          server: {
            hostname: report.hostname || null,
            environment: $("ingest-env").value.trim() || "production",
            role: $("ingest-role").value.trim() || "linux-server",
          },
        }),
      });
      msg.textContent = `Загружено: ${res.hostname}, оценка ${res.effective_score}%.`;
      msg.classList.add("ok");
      await loadOverview();
    } catch (err) {
      msg.textContent = "Ошибка: " + err.message;
      msg.classList.add("err");
    }
  });

  function setDefaultExpiry() {
    const d = new Date(Date.now() + 30 * 86400 * 1000);
    $("exc-expires").value = d.toISOString().slice(0, 16);
  }

  async function refreshAll() {
    try {
      await loadOverview();
      $("api-status").textContent = "API онлайн";
      $("api-status").className = "badge badge-ok";
    } catch (err) {
      $("api-status").textContent = "Ошибка API";
      $("api-status").className = "badge sev-critical";
    }
  }

  setDefaultExpiry();
  refreshAll();
})();
