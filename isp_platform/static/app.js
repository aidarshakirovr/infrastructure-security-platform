(() => {
  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmtDate = (iso) => {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return d.toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
    } catch {
      return iso;
    }
  };
  const fmtUtc = (iso) => {
    if (!iso) return "—";
    try {
      return new Date(iso).toISOString().replace("T", " ").slice(0, 19) + " UTC";
    } catch {
      return iso;
    }
  };

  let cachedServers = [];
  let currentAuth = null;
  let overdueOnlyMode = false;

  const TOKEN_KEY = "isp_api_token";
  const getToken = () => { try { return sessionStorage.getItem(TOKEN_KEY) || ""; } catch { return ""; } };
  const setToken = (t) => { try { if (t) sessionStorage.setItem(TOKEN_KEY, t); else sessionStorage.removeItem(TOKEN_KEY); } catch {} };

  function hasPerm(perm) {
    if (!currentAuth) return true;
    // В локальном демо-режиме без аутентификации и без auth_required показываем доступные действия
    if (!currentAuth.authenticated && !currentAuth.auth_required && currentAuth.auth_method === "anonymous") {
      return true;
    }
    return Array.isArray(currentAuth.permissions) && currentAuth.permissions.includes(perm);
  }

  function applyPermissions() {
    document.querySelectorAll("[data-perm]").forEach((el) => {
      const perm = el.getAttribute("data-perm");
      const allowed = hasPerm(perm);
      el.classList.toggle("hidden", !allowed);
    });
    const badge = $("user-badge");
    const btnLogin = $("btn-login");
    const btnLogout = $("btn-logout");
    if (currentAuth && currentAuth.authenticated) {
      badge.textContent = currentAuth.username + " (" + currentAuth.role_label + ")";
      btnLogin.classList.add("hidden");
      btnLogout.classList.remove("hidden");
    } else if (currentAuth && currentAuth.auth_required) {
      badge.textContent = "Требуется вход";
      btnLogin.classList.remove("hidden");
      btnLogout.classList.add("hidden");
    } else {
      badge.textContent = "Локальный режим";
      btnLogin.classList.remove("hidden");
      btnLogout.classList.add("hidden");
    }
    const oidcBox = $("oidc-login-box");
    if (oidcBox && currentAuth) {
      oidcBox.classList.toggle("hidden", !currentAuth.oidc_enabled);
    }
  }

  function askToken(message) {
    const entered = window.prompt(message || "Введите API-токен (ISP_API_TOKEN или сервисный токен):", "");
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
    try {
      const j = await res.json();
      detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail || j);
    } catch {}
    return detail;
  }

  async function api(path, opts = {}) {
    const method = (opts.method || "GET").toUpperCase();
    const isWrite = !["GET", "HEAD", "OPTIONS"].includes(method);
    const send = () => {
      const headers = Object.assign({}, opts.headers || {});
      const token = getToken();
      if (token) headers["X-API-Token"] = token;
      return fetch(path, Object.assign({ credentials: "same-origin" }, opts, { headers }));
    };
    let res = await send();
    if (res.status === 401 && currentAuth && currentAuth.auth_required) {
      openLoginModal();
      throw new Error(await readError(res));
    }
    if (isWrite && res.status === 401 && !(currentAuth && currentAuth.authenticated)) {
      const t = askToken("Для операции записи нужен API-токен или вход в систему. Введите ISP_API_TOKEN:");
      if (t) res = await send();
    }
    if (!res.ok) throw new Error(await readError(res));
    const ct = res.headers.get("content-type") || "";
    if (ct.includes("application/json")) return res.json();
    return res.text();
  }

  async function loadAuthMe() {
    try {
      const headers = {};
      const token = getToken();
      if (token) headers["X-API-Token"] = token;
      const res = await fetch("/api/v1/auth/me", { credentials: "same-origin", headers });
      if (res.ok) {
        currentAuth = await res.json();
      }
    } catch {}
    applyPermissions();
  }

  function openLoginModal() {
    $("login-msg").textContent = "";
    $("login-modal").classList.remove("hidden");
  }
  function closeLoginModal() {
    $("login-modal").classList.add("hidden");
  }

  if ($("btn-login")) $("btn-login").addEventListener("click", openLoginModal);
  if ($("btn-close-login")) $("btn-close-login").addEventListener("click", closeLoginModal);
  if ($("btn-oidc-login")) {
    $("btn-oidc-login").addEventListener("click", () => {
      window.location.href = "/api/v1/auth/oidc/login";
    });
  }
  if ($("form-login")) {
    $("form-login").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const msg = $("login-msg");
      msg.textContent = "Вход...";
      msg.className = "form-msg";
      try {
        const res = await fetch("/api/v1/auth/login", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: $("login-username").value.trim(),
            password: $("login-password").value,
          }),
        });
        if (!res.ok) throw new Error(await readError(res));
        currentAuth = await res.json();
        $("form-login").reset();
        closeLoginModal();
        applyPermissions();
        await refreshAll();
      } catch (err) {
        msg.textContent = "Ошибка: " + err.message;
        msg.classList.add("err");
      }
    });
  }
  if ($("btn-logout")) {
    $("btn-logout").addEventListener("click", async () => {
      try {
        const res = await api("/api/v1/auth/logout", { method: "POST" });
        setToken("");
        updateTokenButton();
        if (res && res.oidc_logout_url) {
          window.location.href = res.oidc_logout_url;
          return;
        }
      } catch {}
      await loadAuthMe();
      await refreshAll();
    });
  }

  if ($("btn-token")) {
    $("btn-token").addEventListener("click", async () => {
      if (getToken() && window.confirm("API-токен задан. Очистить его? (Отмена — ввести другой)")) {
        setToken("");
        updateTokenButton();
        await loadAuthMe();
        await refreshAll();
        return;
      }
      askToken();
      await loadAuthMe();
      await refreshAll();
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
    if (name === "audit-log") loadAuditLog();
  }

  document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  document.querySelectorAll("[data-jump]").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.jump)));
  $("btn-refresh").addEventListener("click", () => refreshAll());

  const taskLabels = {
    open: "Open",
    in_progress: "In Progress",
    pending_verification: "Pending Verification",
    resolved: "Resolved",
    accepted_risk: "Accepted Risk",
    false_positive: "False Positive",
    reopened: "Reopened",
  };

  async function loadOverview() {
    const [stats, servers] = await Promise.all([api("/api/v1/dashboard/stats"), api("/api/v1/servers")]);
    cachedServers = servers;

    $("kpi-servers").textContent = stats.servers_count;
    $("kpi-scans-sub").textContent = "Сканов в истории: " + stats.total_scans;
    $("kpi-checks").textContent = stats.checks_count;
    $("kpi-compliance").textContent = stats.compliance_pct + "%";
    $("kpi-compliance-bar").style.width = stats.compliance_pct + "%";
    if ($("kpi-raw-compliance-sub")) {
      $("kpi-raw-compliance-sub").textContent =
        "Фактический аудит (без исключений): " + stats.raw_compliance_pct + "%";
    }
    $("kpi-critical").textContent = stats.critical_findings;
    if ($("kpi-overdue-sub")) {
      $("kpi-overdue-sub").textContent =
        "Просрочено по SLA: " + (stats.overdue_cases_count || 0) + " из " + (stats.open_cases_count || 0);
    }
    $("kpi-remediated").textContent = stats.remediated_findings;
    $("kpi-expired-exc").textContent = stats.expired_exceptions;
    $("kpi-active-exc-sub").textContent =
      "Действующих: " + stats.active_exceptions + " · На согласовании: " + (stats.pending_exceptions || 0);

    $("demo-badge").classList.toggle("hidden", !stats.has_demo_data);
    $("empty-state").classList.toggle("hidden", stats.servers_count > 0);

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
        return '<div class="bar-row"><span><span class="sev sev-' + k + '">' + label + '</span></span>' +
          '<div class="bar-track"><div class="bar-fill" style="width:' + pct + '%;background:' + color + '"></div></div>' +
          '<span class="bar-val">' + val + '</span></div>';
      })
      .join("");

    const cats = (stats.category_compliance || []).slice(0, 8);
    $("category-bars").innerHTML = cats.length
      ? cats
          .map((c) => {
            const color = c.compliance_pct >= 85 ? "var(--ok)" : c.compliance_pct >= 65 ? "var(--warn)" : "var(--critical)";
            return '<div class="bar-row"><span>' + esc(c.category) + '</span>' +
              '<div class="bar-track"><div class="bar-fill" style="width:' + c.compliance_pct + '%;background:' + color + '"></div></div>' +
              '<span class="bar-val">' + c.compliance_pct + '%</span></div>';
          })
          .join("")
      : '<p class="muted">Нет данных по категориям.</p>';

    $("top-failing-body").innerHTML = (stats.top_failing_checks || []).slice(0, 6).length
      ? stats.top_failing_checks
          .slice(0, 6)
          .map(
            (c) =>
              "<tr><td><code>" + esc(c.check_id) + "</code></td><td>" + esc(c.title) +
              '</td><td><span class="sev sev-' + esc(c.severity) + '">' + esc(c.severity) +
              "</span></td><td><strong>" + c.affected_servers + "</strong></td></tr>"
          )
          .join("")
      : '<tr><td colspan="4" class="muted">Открытых нарушений нет.</td></tr>';

    const driftLabels = {
      improved: "Улучшение",
      regressed: "Ухудшение",
      config_changed: "Конфиг изменён",
      added: "Добавлено",
      removed: "Удалено",
    };
    $("recent-drift-body").innerHTML = (stats.recent_drift || []).slice(0, 6).length
      ? stats.recent_drift
          .slice(0, 6)
          .map(
            (d) =>
              "<tr><td>" + esc(d.hostname) + "</td><td><code>" + esc(d.check_id) +
              '</code></td><td><span class="st st-' + esc(d.change_type) + '">' +
              (driftLabels[d.change_type] || esc(d.change_type)) + '</span> <span class="muted">' +
              esc(d.old_status || "") + "→" + esc(d.new_status || "") + '</span></td><td class="muted">' +
              fmtDate(d.detected_at) + "</td></tr>"
          )
          .join("")
      : '<tr><td colspan="4" class="muted">Изменений между сканами пока не зафиксировано.</td></tr>';

    renderServersTables(servers);
    populateServerSelects(servers);
  }

  function scoreClass(v) {
    if (v === null || v === undefined) return "";
    if (v >= 90) return "delta-pos";
    if (v < 70) return "delta-neg";
    return "";
  }

  function renderServersTables(servers) {
    $("overview-servers-body").innerHTML = servers.length
      ? servers
          .map((s) => {
            const delta =
              s.score_delta === null || s.score_delta === undefined
                ? '<span class="delta-zero">—</span>'
                : s.score_delta > 0
                ? '<span class="delta-pos">+' + s.score_delta + "%</span>"
                : s.score_delta < 0
                ? '<span class="delta-neg">' + s.score_delta + "%</span>"
                : '<span class="delta-zero">0%</span>';
            const scoreStr =
              s.effective_score !== null
                ? '<strong class="' + scoreClass(s.effective_score) + '">' + s.effective_score + "%</strong>" +
                  (s.raw_score !== s.effective_score ? ' <span class="muted">(аудит: ' + s.raw_score + "%)</span>" : "")
                : "—";
            return (
              "<tr><td><strong>" + esc(s.hostname) + '</strong><div class="muted">' + esc(s.os_name) +
              (s.ip_address ? " · " + esc(s.ip_address) : "") + "</div></td>" +
              "<td>" + esc(s.environment) + '<div class="muted">' + esc(s.role) + "</div></td>" +
              "<td>" + scoreStr + "</td><td>" + delta + "</td>" +
              "<td>" + (s.critical_open ? '<span class="sev sev-critical">' + s.critical_open + "</span>" : '<span class="muted">0</span>') + "</td>" +
              "<td>" + (s.high_open ? '<span class="sev sev-high">' + s.high_open + "</span>" : '<span class="muted">0</span>') + "</td>" +
              '<td class="muted">' + s.medium_open + " / " + s.low_open + "</td>" +
              '<td class="muted">' + s.waived_count + "</td>" +
              '<td class="muted">' + fmtDate(s.latest_scanned_at) + "</td>" +
              '<td><button class="btn-link" data-history-server="' + s.id + '">История →</button></td></tr>'
            );
          })
          .join("")
      : '<tr><td colspan="10" class="muted">Серверы не найдены.</td></tr>';

    $("servers-count-label").textContent = "Всего: " + servers.length;
    $("servers-list-body").innerHTML = servers.length
      ? servers
          .map(
            (s) =>
              '<tr class="clickable-row" data-select-server="' + s.id + '"><td><strong>' + esc(s.hostname) +
              '</strong><div class="muted">' + esc(s.role) + "</div></td><td>" + esc(s.environment) +
              "</td><td><strong>" + (s.effective_score ?? "—") + '%</strong><div class="muted">аудит: ' +
              (s.raw_score ?? "—") + "%</div></td><td>" + (s.critical_open + s.high_open + s.medium_open + s.low_open) +
              (s.overdue_cases_count ? ' <span class="badge badge-overdue">SLA:' + s.overdue_cases_count + "</span>" : "") +
              '</td><td class="muted">' + s.scans_count + "</td></tr>"
          )
          .join("")
      : '<tr><td colspan="5" class="muted">Нет данных.</td></tr>';
  }

  function populateServerSelects(servers) {
    const fills = [
      ["filter-server", "Все серверы"],
      ["drift-filter-server", "Все серверы"],
      ["exc-server", "Глобально (все серверы)"],
    ];
    for (const [id, firstLabel] of fills) {
      const el = $(id);
      if (!el) continue;
      const prev = el.value;
      el.innerHTML =
        '<option value="">' + firstLabel + "</option>" +
        servers.map((s) => '<option value="' + s.id + '">' + esc(s.hostname) + " (" + esc(s.environment) + ")</option>").join("");
      el.value = prev;
    }
  }

  async function loadServerHistory(serverId) {
    const srv = cachedServers.find((s) => s.id === Number(serverId));
    $("history-title").textContent = srv ? "История: " + srv.hostname : "История проверок";
    $("history-subtitle").textContent = srv ? srv.environment + " · " + srv.os_name : "";
    const box = $("history-content");
    box.innerHTML = '<p class="muted">Загрузка истории...</p>';
    try {
      const scans = await api("/api/v1/servers/" + serverId + "/history");
      if (!scans.length) {
        box.innerHTML = '<p class="muted">Для этого сервера ещё нет сканов.</p>';
        return;
      }
      box.innerHTML = scans
        .map((sc) => {
          const dr = sc.drift_summary || {};
          const drText = Object.values(dr).some((v) => v > 0)
            ? '<div class="muted">Дрейф: +' + (dr.improved || 0) + " улучшений, " + (dr.regressed || 0) + " ухудшений, " + (dr.config_changed || 0) + " изм. конфига</div>"
            : "";
          return (
            '<div class="history-item"><div><strong>Скан #' + sc.id + "</strong> · " + fmtDate(sc.scanned_at) +
            '</div><div>Политика: <strong>' + sc.effective_score + "%</strong> · Аудит: " + sc.raw_score +
            "% · PASS " + sc.pass_count + " / FAIL " + sc.fail_count + " / WARN " + sc.warn_count +
            (sc.waived_count ? " / WAIVED " + sc.waived_count : "") + "</div>" + drText + "</div>"
          );
        })
        .join("");
    } catch (err) {
      box.innerHTML = '<p class="form-msg err">' + esc(err.message) + "</p>";
    }
  }

  document.addEventListener("click", (ev) => {
    const histBtn = ev.target.closest("[data-history-server]");
    if (histBtn) {
      switchTab("servers");
      loadServerHistory(histBtn.getAttribute("data-history-server"));
      return;
    }
    const srvRow = ev.target.closest("[data-select-server]");
    if (srvRow) {
      loadServerHistory(srvRow.getAttribute("data-select-server"));
      return;
    }
    const caseBtn = ev.target.closest("[data-open-case]");
    if (caseBtn) {
      openCaseModal(caseBtn.getAttribute("data-open-case"));
      return;
    }
    const excBtn = ev.target.closest("[data-new-exc]");
    if (excBtn) {
      const [sid, cid] = excBtn.getAttribute("data-new-exc").split("|");
      switchTab("exceptions");
      $("exc-server").value = sid;
      $("exc-check-id").value = cid;
      return;
    }
    const approveBtn = ev.target.closest("[data-approve-exc]");
    if (approveBtn) {
      handleApproveException(approveBtn.getAttribute("data-approve-exc"));
      return;
    }
    const rejectBtn = ev.target.closest("[data-reject-exc]");
    if (rejectBtn) {
      handleRejectException(rejectBtn.getAttribute("data-reject-exc"));
      return;
    }
    const revokeBtn = ev.target.closest("[data-revoke-exc]");
    if (revokeBtn) {
      handleRevokeException(revokeBtn.getAttribute("data-revoke-exc"));
      return;
    }
    const reqBtn = ev.target.closest("[data-correlate-req]");
    if (reqBtn) {
      $("audit-filter-reqid").value = reqBtn.getAttribute("data-correlate-req");
      loadAuditLog();
      return;
    }
  });

  // --- FINDINGS & SLA WORKFLOW ---
  async function loadFindings() {
    const params = new URLSearchParams();
    const sid = $("filter-server").value;
    const sev = $("filter-severity").value;
    const st = $("filter-status").value;
    const ts = $("filter-task-status") ? $("filter-task-status").value : "";
    const q = $("filter-search").value.trim();

    if (sid) params.set("server_id", sid);
    if (sev) params.set("severity", sev);
    if (ts) params.set("task_status", ts);
    if (q) params.set("search", q);

    if (st === "open") {
      params.set("only_open", "true");
    } else if (st === "all") {
      params.set("only_open", "false");
    } else {
      params.set("only_open", "false");
      params.set("status", st);
    }

    let items = await api("/api/v1/findings?" + params.toString());
    if (overdueOnlyMode) {
      items = items.filter((f) => f.is_overdue);
    }
    $("findings-count-label").textContent = "Показано: " + items.length + (overdueOnlyMode ? " (только просроченные SLA)" : "");
    const canTriage = hasPerm("findings:triage");
    const canReqExc = hasPerm("exceptions:request");

    $("findings-body").innerHTML = items.length
      ? items
          .map((f) => {
            const slaHtml = f.due_at
              ? '<div class="muted">SLA: ' + fmtDate(f.due_at) +
                (f.is_overdue ? ' <span class="badge badge-overdue">ПРОСРОЧЕНО</span>' : "") + "</div>"
              : "";
            const assigneeHtml = f.assignee ? '<div class="muted">Исполнитель: ' + esc(f.assignee) + "</div>" : "";
            const taskBadge =
              '<div><span class="badge badge-role">' + esc(taskLabels[f.task_status] || f.task_status) + "</span>" +
              (f.reopened_count ? ' <span class="muted">×' + f.reopened_count + "</span>" : "") + "</div>";
            const actions = [];
            if (f.case_id && canTriage) {
              actions.push('<button class="btn btn-secondary btn-xs" data-open-case="' + f.case_id + '" type="button">Задача</button>');
            }
            if (canReqExc && f.effective_status !== "WAIVED") {
              actions.push('<button class="btn btn-secondary btn-xs" data-new-exc="' + f.server_id + "|" + esc(f.check_id) + '" type="button">Исключение</button>');
            }
            return (
              "<tr><td><strong>" + esc(f.hostname) + "</strong></td>" +
              "<td><code>" + esc(f.check_id) + "</code><div>" + esc(f.title) + '</div><div class="muted">' + esc(f.cis || f.category) + "</div></td>" +
              '<td><span class="sev sev-' + esc(f.severity) + '">' + esc(f.severity) + "</span></td>" +
              '<td><span class="st st-' + esc(f.effective_status.toLowerCase()) + '">' + esc(f.effective_status) + "</span>" +
              (f.status !== f.effective_status ? ' <span class="muted">(аудит: ' + esc(f.status) + ")</span>" : "") +
              taskBadge + assigneeHtml + slaHtml + "</td>" +
              "<td><div>" + esc(f.found) + '</div><div class="remediation-box">' + esc(f.remediation || "—") + "</div></td>" +
              "<td>" + (actions.join(" ") || '<span class="muted">—</span>') + "</td></tr>"
            );
          })
          .join("")
      : '<tr><td colspan="6" class="muted">Нарушений по заданным фильтрам нет.</td></tr>';
  }

  $("btn-apply-findings").addEventListener("click", () => { overdueOnlyMode = false; loadFindings(); });
  if ($("btn-overdue-only")) {
    $("btn-overdue-only").addEventListener("click", () => {
      overdueOnlyMode = !overdueOnlyMode;
      $("btn-overdue-only").classList.toggle("btn-primary", overdueOnlyMode);
      loadFindings();
    });
  }
  if ($("btn-check-sla")) {
    $("btn-check-sla").addEventListener("click", async () => {
      try {
        const r = await api("/api/v1/findings/sla/check", { method: "POST" });
        window.alert("Проверка SLA завершена. Просрочено: " + r.overdue_count + ", уведомлений владельцам: " + r.owner_notifications + ", эскалаций: " + r.escalations);
        await Promise.all([loadFindings(), loadOverview()]);
      } catch (err) {
        window.alert("Ошибка: " + err.message);
      }
    });
  }
  if ($("btn-export-findings")) {
    $("btn-export-findings").addEventListener("click", async () => {
      try {
        const sid = $("filter-server").value;
        const url = "/api/v1/exports/findings?format=csv" + (sid ? "&server_id=" + encodeURIComponent(sid) : "");
        const csvText = await api(url);
        const blob = new Blob([csvText], { type: "text/csv;charset=utf-8;" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "isp-findings.csv";
        a.click();
      } catch (err) {
        window.alert("Ошибка экспорта: " + err.message);
      }
    });
  }

  // Case modal
  async function openCaseModal(caseId) {
    $("case-msg").textContent = "";
    $("case-modal").classList.remove("hidden");
    try {
      const c = await api("/api/v1/findings/cases/" + caseId);
      $("case-id-input").value = c.id;
      $("case-status-input").value = c.task_status;
      $("case-assignee-input").value = c.assignee || "";
      $("case-comment-input").value = "";
      $("case-meta").innerHTML =
        "<strong>" + esc(c.hostname) + " · " + esc(c.check_id) + "</strong> (" + esc(c.severity) + ")<br>" +
        "Результат последней проверки: <code>" + esc(c.latest_check_status) + "</code> · Срок SLA: " + fmtUtc(c.due_at) +
        (c.is_overdue ? ' <span class="badge badge-overdue">ПРОСРОЧЕНО</span>' : "");
      $("case-history-list").innerHTML = (c.history || []).length
        ? c.history
            .map(
              (h) =>
                '<div class="history-item"><div><strong>' + esc(h.old_status || "new") + " → " + esc(h.new_status) +
                '</strong> <span class="muted">(' + esc(h.actor_id) + " · " + fmtUtc(h.created_at) + ")</span></div><div>" +
                esc(h.comment) + "</div></div>"
            )
            .join("")
        : '<p class="muted">История пуста.</p>';
    } catch (err) {
      $("case-msg").textContent = "Ошибка: " + err.message;
      $("case-msg").className = "form-msg err";
    }
  }
  if ($("btn-close-case")) $("btn-close-case").addEventListener("click", () => $("case-modal").classList.add("hidden"));
  if ($("form-case-update")) {
    $("form-case-update").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const msg = $("case-msg");
      msg.textContent = "Сохранение...";
      msg.className = "form-msg";
      const cid = $("case-id-input").value;
      const comment = $("case-comment-input").value.trim();
      try {
        await api("/api/v1/findings/cases/" + cid, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            task_status: $("case-status-input").value,
            assignee: $("case-assignee-input").value.trim() || null,
            comment,
            reason: comment,
          }),
        });
        msg.textContent = "Задача обновлена.";
        msg.classList.add("ok");
        await openCaseModal(cid);
        await Promise.all([loadFindings(), loadOverview()]);
      } catch (err) {
        msg.textContent = "Ошибка: " + err.message;
        msg.classList.add("err");
      }
    });
  }

  // --- DRIFT ---
  async function loadDrift() {
    const params = new URLSearchParams();
    const sid = $("drift-filter-server").value;
    const ct = $("drift-filter-type").value;
    if (sid) params.set("server_id", sid);
    if (ct) params.set("change_type", ct);
    const items = await api("/api/v1/drift?" + params.toString());
    $("drift-body").innerHTML = items.length
      ? items
          .map(
            (d) =>
              "<tr><td>" + fmtDate(d.detected_at) + "</td><td><strong>" + esc(d.hostname) + "</strong></td>" +
              "<td><code>" + esc(d.check_id) + '</code> <span class="muted">' + esc(d.title) + "</span></td>" +
              '<td><span class="st st-' + esc(d.change_type) + '">' + esc(d.change_type) + "</span></td>" +
              "<td>" + esc(d.old_status || "—") + " → " + esc(d.new_status || "—") + '</td><td class="muted">' +
              esc(d.new_found || d.old_found || "—") + "</td></tr>"
          )
          .join("")
      : '<tr><td colspan="6" class="muted">Событий дрейфа не найдено.</td></tr>';
  }
  $("btn-apply-drift").addEventListener("click", loadDrift);

  // --- EXCEPTIONS & APPROVAL WORKFLOW ---
  function setDefaultExpiry() {
    const el = $("exc-expires");
    if (!el) return;
    const d = new Date(Date.now() + 14 * 86400 * 1000);
    el.value = d.toISOString().slice(0, 16);
  }
  setDefaultExpiry();

  async function loadExceptions() {
    const params = new URLSearchParams();
    const st = $("exc-filter-state").value;
    if (st) params.set("state", st);
    const items = await api("/api/v1/exceptions?" + params.toString());
    const canApprove = hasPerm("exceptions:approve");
    const canManage = hasPerm("exceptions:manage");

    $("exceptions-body").innerHTML = items.length
      ? items
          .map((e) => {
            const isOwnRequest =
              currentAuth &&
              currentAuth.authenticated &&
              ((currentAuth.user_id && e.requested_by_user_id && currentAuth.user_id === e.requested_by_user_id) ||
                (e.requested_by && currentAuth.username.toLowerCase() === e.requested_by.toLowerCase()));
            const btns = [];
            if (e.effective_state === "pending" && canApprove && !isOwnRequest) {
              btns.push('<button class="btn btn-primary btn-xs" data-approve-exc="' + e.id + '" type="button">Согласовать</button>');
              btns.push('<button class="btn btn-secondary btn-xs" data-reject-exc="' + e.id + '" type="button">Отклонить</button>');
            } else if (e.effective_state === "pending" && isOwnRequest) {
              btns.push('<span class="muted">Своя заявка</span>');
            }
            if (e.effective_state === "active" && canManage) {
              btns.push('<button class="btn btn-secondary btn-xs" data-revoke-exc="' + e.id + '" type="button">Отозвать</button>');
            }
            const jiraHtml = e.jira_url
              ? ' · <a href="' + esc(e.jira_url) + '" target="_blank" rel="noopener">Jira</a>'
              : "";
            const compHtml = e.compensating_controls
              ? '<div class="muted">Компенс. меры: ' + esc(e.compensating_controls) + "</div>"
              : "";
            const approverInfo =
              e.approved_by || (e.approver_username ? "Ожидает: " + e.approver_username : "—");
            return (
              "<tr><td>" + esc(e.hostname || "Глобально") + '<div class="muted">Владелец: ' + esc(e.resource_owner || e.requested_by || "—") + "</div></td>" +
              "<td><code>" + esc(e.check_id) + "</code></td>" +
              "<td>" + esc(e.reason) + '<div class="muted">' + esc(e.ticket_ref || "") + jiraHtml + "</div>" + compHtml + "</td>" +
              "<td>" + esc(approverInfo) + "</td>" +
              '<td class="muted">' + fmtDate(e.expires_at) + "</td>" +
              '<td><span class="st st-' + esc(e.effective_state) + '">' + esc(e.effective_state) + "</span></td>" +
              "<td>" + (btns.join(" ") || '<span class="muted">—</span>') + "</td></tr>"
            );
          })
          .join("")
      : '<tr><td colspan="7" class="muted">Исключений не найдено.</td></tr>';
  }
  $("btn-apply-exc").addEventListener("click", loadExceptions);

  async function handleApproveException(id) {
    const reason = window.prompt("Комментарий согласующего (необязательно):", "Согласовано при наличии компенсирующих мер");
    if (reason === null) return;
    try {
      await api("/api/v1/exceptions/" + id + "/approve", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason }),
      });
      await Promise.all([loadExceptions(), loadOverview()]);
    } catch (err) {
      window.alert("Ошибка согласования: " + err.message);
    }
  }

  async function handleRejectException(id) {
    const reason = window.prompt("Укажите причину отказа:", "");
    if (!reason || !reason.trim()) return;
    try {
      await api("/api/v1/exceptions/" + id + "/reject", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason: reason.trim() }),
      });
      await Promise.all([loadExceptions(), loadOverview()]);
    } catch (err) {
      window.alert("Ошибка: " + err.message);
    }
  }

  async function handleRevokeException(id) {
    const reason = window.prompt("Причина отзыва исключения:", "Риск устраняется / срок пересмотрен");
    if (reason === null) return;
    try {
      await api("/api/v1/exceptions/" + id + "/revoke", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason }),
      });
      await Promise.all([loadExceptions(), loadOverview()]);
    } catch (err) {
      window.alert("Ошибка: " + err.message);
    }
  }

  $("form-exception").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const msg = $("exc-msg");
    msg.textContent = "Отправка заявки...";
    msg.className = "form-msg";
    try {
      const srvVal = $("exc-server").value;
      const body = {
        server_id: srvVal ? Number(srvVal) : null,
        check_id: $("exc-check-id").value.trim().toUpperCase(),
        reason: $("exc-reason").value.trim(),
        resource_owner: $("exc-resource-owner").value.trim(),
        approver_username: $("exc-approver").value.trim() || null,
        compensating_controls: $("exc-compensating").value.trim(),
        approved_by: $("exc-approved-by").value.trim(),
        ticket_ref: $("exc-ticket").value.trim() || null,
        jira_url: $("exc-jira").value.trim() || null,
        expires_at: new Date($("exc-expires").value).toISOString(),
      };
      const created = await api("/api/v1/exceptions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      msg.textContent =
        created.effective_state === "pending"
          ? "Заявка #" + created.id + " создана и ожидает согласования."
          : "Исключение #" + created.id + " создано и активно.";
      msg.classList.add("ok");
      $("form-exception").reset();
      setDefaultExpiry();
      await Promise.all([loadExceptions(), loadOverview()]);
    } catch (err) {
      msg.textContent = "Ошибка: " + err.message;
      msg.classList.add("err");
    }
  });

  // --- AUDIT LOG ---
  async function loadAuditLog() {
    const params = new URLSearchParams();
    const actor = $("audit-filter-actor").value.trim();
    const action = $("audit-filter-action").value.trim();
    const obj = $("audit-filter-object").value.trim();
    const res = $("audit-filter-result").value;
    const reqid = $("audit-filter-reqid").value.trim();
    if (actor) params.set("actor_id", actor);
    if (action) params.set("action", action);
    if (obj) params.set("object_id", obj);
    if (res) params.set("result", res);
    if (reqid) params.set("request_id", reqid);

    try {
      const items = await api("/api/v1/audit-log?" + params.toString());
      $("audit-count-label").textContent = "Событий: " + items.length;
      $("audit-log-body").innerHTML = items.length
        ? items
            .map(
              (a) =>
                '<tr><td class="muted">' + fmtUtc(a.timestamp) + "</td>" +
                "<td><strong>" + esc(a.actor_id) + '</strong><div class="muted">' + esc(a.actor_role) + "</div></td>" +
                "<td><code>" + esc(a.action) + "</code></td>" +
                "<td>" + esc(a.object_type) + (a.object_id ? ":" + esc(a.object_id) : "") + "</td>" +
                '<td><span class="st st-' + esc(a.result === "success" ? "improved" : "regressed") + '">' + esc(a.result) + "</span></td>" +
                '<td><button class="reqid-link" data-correlate-req="' + esc(a.request_id) + '" type="button">' + esc(a.request_id.slice(0, 12)) + "</button></td>" +
                '<td class="muted"><code>' + esc(JSON.stringify(a.details || {})).slice(0, 120) + "</code></td></tr>"
            )
            .join("")
        : '<tr><td colspan="7" class="muted">Записей в журнале действий нет.</td></tr>';
    } catch (err) {
      $("audit-log-body").innerHTML = '<tr><td colspan="7" class="form-msg err">' + esc(err.message) + "</td></tr>";
    }
  }
  if ($("btn-apply-audit")) $("btn-apply-audit").addEventListener("click", loadAuditLog);
  if ($("btn-clear-audit")) {
    $("btn-clear-audit").addEventListener("click", () => {
      ["audit-filter-actor", "audit-filter-action", "audit-filter-object", "audit-filter-result", "audit-filter-reqid"].forEach((id) => {
        if ($(id)) $(id).value = "";
      });
      loadAuditLog();
    });
  }

  // --- CATALOG ---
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
        (c) =>
          "<tr><td><code>" + esc(c.id) + "</code></td><td>" + esc(c.category) + "</td><td>" + esc(c.cis || "—") +
          '</td><td><span class="sev sev-' + esc(c.severity) + '">' + esc(c.severity) + "</span></td><td><strong>" +
          esc(c.title) + "</strong>" + (c.rationale ? '<div class="muted">' + esc(c.rationale) + "</div>" : "") +
          '</td><td class="muted">' + esc((c.mitre || []).join(", ")) + "</td></tr>"
      )
      .join("");
  }
  $("btn-apply-cat").addEventListener("click", loadCatalog);

  // --- INGEST & LOCAL SCAN ---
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
      msg.textContent = "Готово: скан #" + res.id + " (" + res.hostname + ", аудит " + res.raw_score + "%).";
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
      if (!file) throw new Error("Выберите JSON-файл");
      const report = JSON.parse(await file.text());
      const res = await api("/api/v1/scans/ingest", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          report,
          server: {
            environment: $("ingest-env").value.trim() || "production",
            role: $("ingest-role").value.trim() || "linux-server",
          },
        }),
      });
      msg.textContent = "Загружен скан #" + res.id + " (" + res.hostname + ").";
      msg.classList.add("ok");
      await loadOverview();
    } catch (err) {
      msg.textContent = "Ошибка: " + err.message;
      msg.classList.add("err");
    }
  });

  async function refreshAll() {
    try {
      await loadAuthMe();
      await loadOverview();
      $("api-status").textContent = "API онлайн";
      $("api-status").className = "badge badge-ok";
    } catch (err) {
      if (currentAuth && currentAuth.auth_required && !currentAuth.authenticated) {
        $("api-status").textContent = "Войдите в систему";
        $("api-status").className = "badge badge-pending";
      } else {
        $("api-status").textContent = "Ошибка API";
        $("api-status").className = "badge badge-overdue";
      }
    }
  }

  refreshAll();
})();
