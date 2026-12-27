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
  const THEME_KEY = "isp_theme";
  const getToken = () => { try { return sessionStorage.getItem(TOKEN_KEY) || ""; } catch { return ""; } };
  const setToken = (t) => { try { if (t) sessionStorage.setItem(TOKEN_KEY, t); else sessionStorage.removeItem(TOKEN_KEY); } catch {} };

  function getCookie(name) {
    const prefix = name + "=";
    const parts = (document.cookie || "").split(";");
    for (const part of parts) {
      const trimmed = part.trim();
      if (trimmed.startsWith(prefix)) {
        return decodeURIComponent(trimmed.slice(prefix.length));
      }
    }
    return "";
  }

  function getCsrfToken() {
    return getCookie("isp_csrf") || (currentAuth && currentAuth.csrf_token) || "";
  }

  function applyTheme(theme) {
    const mode = theme === "light" ? "light" : "dark";
    if (mode === "light") {
      document.documentElement.setAttribute("data-theme", "light");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
    const btn = $("btn-theme");
    if (btn) btn.textContent = mode === "light" ? "Тёмная тема" : "Светлая тема";
    try { localStorage.setItem(THEME_KEY, mode); } catch {}
  }

  (function initTheme() {
    let saved = "";
    try { saved = localStorage.getItem(THEME_KEY) || ""; } catch {}
    if (!saved && window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
      saved = "light";
    }
    applyTheme(saved || "dark");
    if ($("btn-theme")) {
      $("btn-theme").addEventListener("click", () => {
        const isLight = document.documentElement.getAttribute("data-theme") === "light";
        applyTheme(isLight ? "dark" : "light");
      });
    }
  })();

  let overviewPeriod = 30;
  const sevLabels = {
    critical: "Critical · Критич.",
    high: "High · Высокий",
    medium: "Medium · Средний",
    low: "Low · Низкий",
  };
  const jobStatusLabels = {
    pending: ["Ожидает (pending)", "pill-info"],
    running: ["Выполняется (running)", "pill-warn"],
    done: ["Завершено (done)", "pill-ok"],
    failed: ["Ошибка (failed)", "pill-danger"],
  };
  const deliveryStatusLabels = {
    delivered: ["Доставлено", "pill-ok"],
    failed: ["Ошибка", "pill-danger"],
    skipped: ["Пропущено", "pill-muted"],
  };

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
      if (isWrite) {
        const csrf = getCsrfToken();
        if (csrf && !headers["X-CSRF-Token"]) headers["X-CSRF-Token"] = csrf;
      }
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
    if (name === "scheduler") loadScheduler();
    if (name === "integrations") loadIntegrations();
  }

  document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  const _initHash = (window.location.hash || "").replace(/^#/, "");
  if (_initHash && document.getElementById("tab-" + _initHash)) { switchTab(_initHash); }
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

  function overviewParams() {
    const params = new URLSearchParams();
    params.set("period_days", String(overviewPeriod));
    const env = $("ov-env") ? $("ov-env").value : "";
    const src = $("ov-source") ? $("ov-source").value : "all";
    const q = $("ov-search") ? $("ov-search").value.trim() : "";
    if (env) params.set("environment", env);
    if (src) params.set("data_source", src);
    if (q) params.set("search", q);
    return params;
  }

  async function loadOverview() {
    const params = overviewParams();
    const srvParams = new URLSearchParams();
    if (params.get("environment")) srvParams.set("environment", params.get("environment"));
    if (params.get("data_source")) srvParams.set("data_source", params.get("data_source"));
    if (params.get("search")) srvParams.set("search", params.get("search"));

    const [stats, servers] = await Promise.all([
      api("/api/v1/dashboard/stats?" + params.toString()),
      api("/api/v1/servers?" + srvParams.toString()),
    ]);
    cachedServers = servers;

    const hasScans = stats.scans_count > 0;
    $("kpi-servers").textContent = String(stats.servers_count);
    $("kpi-scans-sub").textContent = "Сканов за период: " + stats.scans_count;
    $("kpi-checks").textContent = String(stats.rules_count ?? stats.checks_count);

    if (stats.avg_effective_score === null || stats.avg_effective_score === undefined) {
      $("kpi-compliance").textContent = "Нет данных";
      $("kpi-compliance-bar").style.width = "0%";
    } else {
      const deltaTxt =
        stats.score_delta === null || stats.score_delta === undefined
          ? ""
          : stats.score_delta > 0
          ? " (+" + stats.score_delta + "%)"
          : stats.score_delta < 0
          ? " (" + stats.score_delta + "%)"
          : " (0%)";
      $("kpi-compliance").textContent = stats.avg_effective_score + "%" + deltaTxt;
      $("kpi-compliance-bar").style.width = stats.avg_effective_score + "%";
    }
    if ($("kpi-raw-compliance-sub")) {
      $("kpi-raw-compliance-sub").textContent =
        stats.avg_raw_score === null || stats.avg_raw_score === undefined
          ? "Фактический аудит: нет данных"
          : "Фактический аудит (без исключений): " + stats.avg_raw_score + "%";
    }

    $("kpi-critical").textContent = hasScans ? String(stats.critical_open) : "Нет данных";
    if ($("kpi-overdue-sub")) {
      $("kpi-overdue-sub").textContent =
        "Просрочено по SLA: " + (stats.overdue_cases_count || 0) + " из " + (stats.open_cases_count || 0);
    }
    $("kpi-remediated").textContent = hasScans ? String(stats.remediated_findings) : "Нет данных";
    $("kpi-expired-exc").textContent = String(stats.expired_exceptions);
    $("kpi-active-exc-sub").textContent =
      "Действующих: " + stats.active_exceptions + " · На согласовании: " + (stats.pending_exceptions || 0);

    if ($("kpi-mttr")) {
      $("kpi-mttr").textContent =
        stats.mttr_hours === null || stats.mttr_hours === undefined
          ? "Нет данных"
          : stats.mttr_hours + " ч";
      $("kpi-mttr-sample").textContent =
        "Закрытых задач в выборке: " + (stats.mttr_resolved_sample_size || 0) +
        " · Закрыто кейсов: " + (stats.resolved_cases_count || 0);
      $("kpi-mttr-explain").textContent = stats.mttr_explanation || "";
    }

    if ($("kpi-stale-servers")) {
      $("kpi-stale-servers").textContent =
        stats.servers_count === 0 ? "Нет данных" : "Устаревших: " + (stats.stale_servers_count || 0);
      $("kpi-source-split").textContent =
        "Рабочих сканов: " + (stats.real_scans_count || 0) + " · Демо-сканов: " + (stats.demo_scans_count || 0);
    }

    $("demo-badge").classList.toggle("hidden", !stats.has_demo_data);
    $("empty-state").classList.toggle("hidden", stats.servers_count > 0 || Boolean(params.get("search") || params.get("environment") || params.get("data_source") !== "all"));

    // Environment breakdown cards
    if ($("env-breakdown")) {
      const envs = stats.environment_breakdown || [];
      $("env-breakdown").innerHTML = envs
        .map((e) => {
          const score = e.avg_effective_score === null || e.avg_effective_score === undefined ? "Нет данных" : e.avg_effective_score + "%";
          const pill = e.critical_open > 0 ? "pill-danger" : e.servers_count === 0 ? "pill-muted" : "pill-ok";
          const statusTxt = e.critical_open > 0 ? "Риск: Critical " + e.critical_open : e.servers_count === 0 ? "Нет серверов" : "Без Critical";
          return (
            '<div class="env-card"><div class="env-card-head"><span>' + esc(e.label || e.environment) +
            '</span><span class="status-pill ' + pill + '">' + esc(statusTxt) + '</span></div>' +
            '<div class="env-metrics"><span>Серверов: <strong>' + e.servers_count + '</strong></span>' +
            '<span>Оценка: <strong>' + esc(score) + '</strong></span>' +
            '<span>Просрочки SLA: <strong>' + (e.overdue_cases || 0) + '</strong></span></div></div>'
          );
        })
        .join("");
    }

    // Trend chart
    if ($("trend-period-label")) {
      $("trend-period-label").textContent = "За " + (stats.period_days || overviewPeriod) + " дн.";
    }
    if ($("trend-chart")) {
      const series = stats.trend_series || [];
      if (!series.length) {
        $("trend-chart").innerHTML = '<p class="muted">За выбранный период и фильтры сканов нет (нет данных).</p>';
      } else {
        const W = 560, H = 210, padL = 42, padR = 24, padT = 24, padB = 30;
        const scores = series.map((pt) => Number(pt.avg_effective_score ?? pt.avg_raw_score ?? 0));
        const minVal = Math.min(...scores);
        const yMin = Math.max(0, Math.floor((minVal - 6) / 5) * 5);
        const yMax = 100;
        const ySpan = Math.max(10, yMax - yMin);
        const plotW = W - padL - padR;
        const plotH = H - padT - padB;
        const xAt = (i) => series.length === 1 ? padL + plotW / 2 : padL + (i / (series.length - 1)) * plotW;
        const yAt = (v) => padT + ((yMax - Math.max(yMin, Math.min(yMax, v))) / ySpan) * plotH;

        const ticks = [yMin, Math.round(yMin + ySpan / 2), yMax];
        const gridSvg = ticks.map((t) => {
          const y = yAt(t).toFixed(1);
          return '<line class="trend-grid-line" x1="' + padL + '" y1="' + y + '" x2="' + (W - padR) + '" y2="' + y + '"/>' +
                 '<text class="trend-axis-label" x="' + (padL - 8) + '" y="' + (Number(y) + 4) + '" text-anchor="end">' + t + '%</text>';
        }).join("");

        const pts = series.map((pt, i) => ({
          x: xAt(i),
          y: yAt(scores[i]),
          val: scores[i],
          date: String(pt.date || ""),
          label: String(pt.date || "").slice(5),
          scans: pt.scans_count ?? pt.scans ?? 0,
        }));

        const polyPoints = pts.map((p) => p.x.toFixed(1) + "," + p.y.toFixed(1)).join(" ");
        const areaPath = pts.length >= 2
          ? "M " + pts[0].x.toFixed(1) + " " + (padT + plotH).toFixed(1) + " " +
            pts.map((p) => "L " + p.x.toFixed(1) + " " + p.y.toFixed(1)).join(" ") +
            " L " + pts[pts.length - 1].x.toFixed(1) + " " + (padT + plotH).toFixed(1) + " Z"
          : "";

        const dotsSvg = pts.map((p) =>
          '<g>' +
          '<circle class="trend-dot" cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) + '" r="4.5">' +
          '<title>' + esc(p.date) + ': соответствие ' + p.val + '%, сканов ' + p.scans + '</title></circle>' +
          '<text class="trend-value-label" x="' + p.x.toFixed(1) + '" y="' + (p.y - 10).toFixed(1) + '" text-anchor="middle">' + p.val + '%</text>' +
          '<text class="trend-axis-label" x="' + p.x.toFixed(1) + '" y="' + (H - 8) + '" text-anchor="middle">' + esc(p.label) + '</text>' +
          '</g>'
        ).join("");

        $("trend-chart").innerHTML =
          '<svg class="trend-svg" viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="Динамика соответствия политикам">' +
          '<defs><linearGradient id="trendGrad" x1="0" y1="0" x2="0" y2="1">' +
          '<stop offset="0%" stop-color="var(--accent)" stop-opacity="0.28"/>' +
          '<stop offset="100%" stop-color="var(--accent)" stop-opacity="0.02"/>' +
          '</linearGradient></defs>' +
          gridSvg +
          (areaPath ? '<path d="' + areaPath + '" fill="url(#trendGrad)"/>' : '') +
          (pts.length >= 2 ? '<polyline class="trend-line" points="' + polyPoints + '"/>' : '') +
          dotsSvg +
          '</svg>';
      }
    }

    // Problem servers
    if ($("problem-servers-body")) {
      const probs = stats.problem_servers || [];
      $("problem-servers-body").innerHTML = probs.length
        ? probs
            .slice(0, 6)
            .map((p) => {
              const score = p.effective_score === null || p.effective_score === undefined ? "Нет данных" : p.effective_score + "%";
              const srcTag = p.is_demo ? ' <span class="status-pill pill-warn">Демо</span>' : ' <span class="status-pill pill-info">Рабочий</span>';
              return (
                "<tr><td><strong>" + esc(p.hostname) + "</strong>" + srcTag +
                (p.server_owners === null || p.server_owners === undefined ? "" : '<div class="muted owner-line">Отв.: ' + (p.server_owners.length ? esc(p.server_owners.join(", ")) : "не назначен") + "</div>") +
                "</td>" +
                "<td>" + esc(p.environment) + "</td>" +
                "<td><strong>" + esc(score) + "</strong></td>" +
                '<td>' + (p.critical_open ? '<span class="sev sev-critical">' + p.critical_open + "</span>" : '<span class="muted">0</span>') + "</td>" +
                '<td>' + (p.overdue_cases ? '<span class="badge badge-overdue">SLA: ' + p.overdue_cases + "</span>" : '<span class="muted">0</span>') + "</td>" +
                '<td><button class="btn-link btn-inline" data-history-server="' + p.server_id + '">История</button>' +
                '<button class="btn-link" data-findings-server="' + p.server_id + '">Нарушения</button></td></tr>'
              );
            })
            .join("")
        : '<tr><td colspan="6" class="muted">Нет данных по серверам для выбранного фильтра.</td></tr>';
    }

    const sevOrder = [
      ["critical", sevLabels.critical, "var(--critical)"],
      ["high", sevLabels.high, "var(--high)"],
      ["medium", sevLabels.medium, "var(--medium)"],
      ["low", sevLabels.low, "var(--low)"],
    ];
    const sevDist = stats.severity_distribution || stats.open_findings_by_severity || {};
    const maxSev = Math.max(1, ...sevOrder.map(([k]) => sevDist[k] || 0));
    $("severity-bars").innerHTML = sevOrder
      .map(([k, label, color]) => {
        const val = sevDist[k] || 0;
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
              '<tr><td><button class="btn-link" type="button" data-findings-check="' + esc(c.check_id) + '"><code>' + esc(c.check_id) + "</code></button></td><td>" + esc(c.title) +
              '</td><td><span class="sev sev-' + esc(c.severity) + '">' + esc(sevLabels[c.severity] || c.severity) +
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
              '<tr><td><button class="btn-link" type="button" data-history-server="' + d.server_id + '">' + esc(d.hostname) +
              '</button></td><td><button class="btn-link" type="button" data-findings-check="' + esc(d.check_id) + '"><code>' + esc(d.check_id) +
              '</code></button></td><td><span class="st st-' + esc(d.change_type) + '">' +
              (driftLabels[d.change_type] || esc(d.change_type)) + '</span> <span class="muted">' +
              esc(d.old_status || "") + "→" + esc(d.new_status || "") + '</span></td><td class="muted">' +
              fmtDate(d.detected_at) + "</td></tr>"
          )
          .join("")
      : '<tr><td colspan="4" class="muted">Изменений между сканами пока не зафиксировано.</td></tr>';

    renderServersTables(servers);
    populateServerSelects(servers);
  }

  function ownersCell(owners) {
    if (owners === null || owners === undefined) return '<span class="muted" title="Недоступно для вашей роли">Скрыто</span>';
    if (!owners.length) return '<span class="muted">Не назначен</span>';
    return esc(owners.join(", "));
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
              "<td>" + ownersCell(s.owners) + "</td>" +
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
      : '<tr><td colspan="11" class="muted">Серверы не найдены.</td></tr>';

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
      ["sched-server", "— не выбран —"],
      ["rep-server", "Все доступные серверы"],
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
    const fSrvBtn = ev.target.closest("[data-findings-server]");
    if (fSrvBtn) {
      switchTab("findings");
      if ($("filter-server")) $("filter-server").value = fSrvBtn.getAttribute("data-findings-server");
      loadFindings();
      return;
    }
    const fChkBtn = ev.target.closest("[data-findings-check]");
    if (fChkBtn) {
      switchTab("findings");
      if ($("filter-search")) $("filter-search").value = fChkBtn.getAttribute("data-findings-check");
      loadFindings();
      return;
    }
    const toggleSchedBtn = ev.target.closest("[data-toggle-schedule]");
    if (toggleSchedBtn) {
      const [sid, curEnabled] = toggleSchedBtn.getAttribute("data-toggle-schedule").split("|");
      api("/api/v1/scheduler/schedules/" + sid, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: curEnabled !== "true" }),
      })
        .then(() => loadScheduler())
        .catch((err) => alert("Ошибка обновления расписания: " + err.message));
      return;
    }
    const exportBtn = ev.target.closest("[data-export-kind]");
    if (exportBtn) {
      downloadReport(exportBtn.getAttribute("data-export-kind"), exportBtn.getAttribute("data-export-fmt"));
      return;
    }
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

  // --- OVERVIEW FILTERS (v1.2) ---
  document.querySelectorAll(".period-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      overviewPeriod = Number(btn.getAttribute("data-period") || "30");
      document.querySelectorAll(".period-pill").forEach((b) => b.classList.toggle("active", b === btn));
      loadOverview();
    });
  });
  ["ov-env", "ov-source"].forEach((id) => {
    if ($(id)) $(id).addEventListener("change", () => loadOverview());
  });
  let searchTimer = null;
  if ($("ov-search")) {
    $("ov-search").addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => loadOverview(), 250);
    });
  }
  if ($("ov-reset-filters")) {
    $("ov-reset-filters").addEventListener("click", () => {
      overviewPeriod = 30;
      document.querySelectorAll(".period-pill").forEach((b) => b.classList.toggle("active", b.getAttribute("data-period") === "30"));
      if ($("ov-env")) $("ov-env").value = "";
      if ($("ov-source")) $("ov-source").value = "all";
      if ($("ov-search")) $("ov-search").value = "";
      loadOverview();
    });
  }

  // --- SCHEDULER, JOBS & FRESHNESS (v1.2) ---
  async function loadScheduler() {
    if (!hasPerm("schedules:read")) return;
    try {
      const statusQ = $("jobs-status-filter") && $("jobs-status-filter").value ? "?status=" + encodeURIComponent($("jobs-status-filter").value) : "";
      const [schedules, freshness, jobs] = await Promise.all([
        api("/api/v1/scheduler/schedules"),
        api("/api/v1/scheduler/freshness"),
        api("/api/v1/scheduler/jobs" + statusQ),
      ]);

      $("schedules-body").innerHTML = schedules.length
        ? schedules
            .map((s) => {
              const target = s.server_hostname || s.target_group || s.target_type;
              const cadence = s.cron_expr ? "cron: " + s.cron_expr : "каждые " + s.interval_minutes + " мин";
              const stPill = s.enabled ? '<span class="status-pill pill-ok">Активно</span>' : '<span class="status-pill pill-muted">Пауза</span>';
              const actionBtn = hasPerm("schedules:manage")
                ? '<button type="button" class="btn btn-secondary btn-xs" data-toggle-schedule="' + s.id + "|" + String(s.enabled) + '">' + (s.enabled ? "Пауза" : "Включить") + "</button>"
                : "";
              return (
                "<tr><td><strong>" + esc(s.name) + "</strong></td><td>" + esc(target) +
                "</td><td><code>" + esc(cadence) + "</code></td><td>" + esc(s.timezone) +
                '</td><td class="muted">' + fmtDate(s.next_run_at) + "</td><td>" + stPill + "</td><td>" + actionBtn + "</td></tr>"
              );
            })
            .join("")
        : '<tr><td colspan="7" class="muted">Расписаний пока нет.</td></tr>';

      const staleCount = freshness.filter((f) => f.is_stale).length;
      if ($("freshness-summary")) {
        $("freshness-summary").textContent = "Устаревших серверов: " + staleCount + " из " + freshness.length;
      }
      $("freshness-body").innerHTML = freshness.length
        ? freshness
            .map((f) => {
              const ageVal = f.hours_since_last_scan ?? f.age_hours;
              const age = ageVal === null || ageVal === undefined ? "Нет данных" : Number(ageVal).toFixed(1) + " ч";
              const pill = f.last_success_at === null
                ? '<span class="status-pill pill-muted">Нет сканов</span>'
                : f.is_stale
                ? '<span class="status-pill pill-danger">Устарел</span>'
                : '<span class="status-pill pill-ok">Актуален</span>';
              return (
                '<tr><td><button class="btn-link" type="button" data-history-server="' + f.server_id + '">' + esc(f.hostname) +
                "</button></td><td>" + esc(f.environment) + '</td><td class="muted">' + fmtDate(f.last_success_at) +
                "</td><td>" + esc(age) + "</td><td>" + (f.failure_count || 0) + "</td><td>" + pill + "</td></tr>"
              );
            })
            .join("")
        : '<tr><td colspan="6" class="muted">Серверов нет.</td></tr>';

      $("jobs-body").innerHTML = jobs.length
        ? jobs
            .map((j) => {
              const [lbl, cls] = jobStatusLabels[j.status] || [j.status, "pill-muted"];
              return (
                "<tr><td><code>" + esc(j.run_id) + "</code></td><td>" + esc(j.job_type) +
                "</td><td>" + esc(j.server_hostname || "—") +
                '</td><td><span class="status-pill ' + cls + '">' + esc(lbl) + "</span></td>" +
                "<td>" + j.attempt + " / " + j.max_retries + '</td><td class="muted">' + fmtDate(j.next_retry_at) +
                '</td><td class="muted">' + esc(j.error_message || (j.result && Object.keys(j.result).length ? JSON.stringify(j.result).slice(0, 100) : "—")) + "</td></tr>"
              );
            })
            .join("")
        : '<tr><td colspan="7" class="muted">Очередь задач пуста.</td></tr>';
    } catch (err) {
      if ($("jobs-body")) $("jobs-body").innerHTML = '<tr><td colspan="7" class="form-msg err">' + esc(err.message) + "</td></tr>";
    }
  }

  if ($("jobs-status-filter")) $("jobs-status-filter").addEventListener("change", loadScheduler);
  if ($("btn-reload-scheduler")) $("btn-reload-scheduler").addEventListener("click", loadScheduler);
  if ($("btn-worker-tick")) {
    $("btn-worker-tick").addEventListener("click", async () => {
      try {
        await api("/api/v1/scheduler/worker/tick", { method: "POST" });
        await loadScheduler();
      } catch (err) {
        alert("Ошибка запуска воркера: " + err.message);
      }
    });
  }
  if ($("form-schedule")) {
    $("form-schedule").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const msg = $("sched-msg");
      msg.textContent = "Сохранение...";
      msg.className = "form-msg";
      try {
        const sid = $("sched-server").value;
        await api("/api/v1/scheduler/schedules", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: $("sched-name").value.trim(),
            target_type: $("sched-target-type").value,
            server_id: sid ? Number(sid) : null,
            target_group: $("sched-group").value.trim() || null,
            interval_minutes: Number($("sched-interval").value || "1440"),
            cron_expr: $("sched-cron").value.trim(),
            timezone: $("sched-tz").value.trim() || "Europe/Moscow",
            max_retries: Number($("sched-retries").value || "3"),
          }),
        });
        msg.textContent = "Расписание создано.";
        msg.classList.add("ok");
        $("form-schedule").reset();
        $("sched-tz").value = "Europe/Moscow";
        $("sched-interval").value = "1440";
        $("sched-retries").value = "3";
        await loadScheduler();
      } catch (err) {
        msg.textContent = "Ошибка: " + err.message;
        msg.classList.add("err");
      }
    });
  }

  // --- INTEGRATIONS & DELIVERIES (v1.2) ---
  async function loadIntegrations() {
    if (!hasPerm("integrations:read")) return;
    try {
      const params = new URLSearchParams();
      if ($("deliv-channel-filter") && $("deliv-channel-filter").value) params.set("channel", $("deliv-channel-filter").value);
      if ($("deliv-status-filter") && $("deliv-status-filter").value) params.set("status", $("deliv-status-filter").value);

      const [channels, schema, deliveries] = await Promise.all([
        api("/api/v1/integrations/channels"),
        api("/api/v1/integrations/siem-schema"),
        api("/api/v1/integrations/deliveries?" + params.toString()),
      ]);

      $("channels-grid").innerHTML = channels
        .map((ch) => {
          const pill = ch.enabled
            ? '<span class="status-pill pill-ok">Включён</span>'
            : '<span class="status-pill pill-muted">Отключён</span>';
          return (
            '<div class="channel-card"><div class="env-card-head"><span>' + esc(ch.channel.toUpperCase()) +
            "</span>" + pill + '</div><div class="env-metrics">' +
            "<span>Доставлено: <strong>" + ch.delivered_count + "</strong></span>" +
            "<span>Ошибок: <strong>" + ch.failed_count + "</strong></span></div>" +
            (ch.last_error ? '<div class="muted mt-8">Последняя ошибка: ' + esc(ch.last_error).slice(0, 90) + "</div>" : "") +
            "</div>"
          );
        })
        .join("");

      if ($("siem-schema-box")) {
        $("siem-schema-box").innerHTML =
          "<strong>SIEM-схема v" + esc(schema.schema_version) + "</strong> · Форматы: " +
          esc((schema.formats || []).join(", ")) + "<br />" +
          "Исключённые данные (конфиденциальность): <code>" + esc((schema.excluded_data || []).join(", ")) + "</code>";
      }

      $("deliveries-body").innerHTML = deliveries.length
        ? deliveries
            .map((d) => {
              const [lbl, cls] = deliveryStatusLabels[d.status] || [d.status, "pill-muted"];
              return (
                '<tr><td class="muted">' + fmtDate(d.created_at) + "</td><td><strong>" + esc(d.channel) +
                "</strong></td><td><code>" + esc(d.event_type) + '</code></td><td><span class="sev sev-' + esc(d.severity) +
                '">' + esc(sevLabels[d.severity] || d.severity) + '</span></td><td><span class="status-pill ' + cls +
                '">' + esc(lbl) + '</span></td><td class="muted">' + esc(d.external_ref || d.error_message || "—") + "</td></tr>"
              );
            })
            .join("")
        : '<tr><td colspan="6" class="muted">Записей о доставке пока нет.</td></tr>';
    } catch (err) {
      if ($("deliveries-body")) $("deliveries-body").innerHTML = '<tr><td colspan="6" class="form-msg err">' + esc(err.message) + "</td></tr>";
    }
  }

  ["deliv-channel-filter", "deliv-status-filter"].forEach((id) => {
    if ($(id)) $(id).addEventListener("change", loadIntegrations);
  });

  if ($("form-test-dispatch")) {
    $("form-test-dispatch").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const msg = $("disp-msg");
      msg.textContent = "Отправка...";
      msg.className = "form-msg";
      try {
        const rows = await api("/api/v1/integrations/dispatch-test", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            event_type: $("disp-event-type").value,
            severity: $("disp-severity").value,
            hostname: $("disp-hostname").value.trim() || "prod-app-01",
            summary: $("disp-summary").value.trim(),
          }),
        });
        msg.textContent = rows.length ? "Обработано каналов: " + rows.length : "Все каналы отключены (0 отправок).";
        msg.classList.add("ok");
        await loadIntegrations();
      } catch (err) {
        msg.textContent = "Ошибка: " + err.message;
        msg.classList.add("err");
      }
    });
  }

  // --- REPORTS EXPORT (v1.2) ---
  async function downloadReport(kind, fmt) {
    const msg = $("rep-msg");
    if (msg) {
      msg.textContent = "Формирование отчёта (" + kind + " / " + fmt.toUpperCase() + ")...";
      msg.className = "form-msg";
    }
    try {
      const params = new URLSearchParams();
      params.set("format", fmt);
      params.set("period_days", $("rep-period") ? $("rep-period").value : "30");
      if ($("rep-env") && $("rep-env").value) params.set("environment", $("rep-env").value);
      if ($("rep-server") && $("rep-server").value) params.set("server_id", $("rep-server").value);
      if (kind === "technical" && $("rep-severity") && $("rep-severity").value) params.set("severity", $("rep-severity").value);
      if ($("rep-source") && $("rep-source").value) params.set("data_source", $("rep-source").value);

      const headers = {};
      const token = getToken();
      if (token) headers["X-API-Token"] = token;
      const res = await fetch("/api/v1/exports/reports/" + kind + "?" + params.toString(), {
        credentials: "same-origin",
        headers,
      });
      if (!res.ok) throw new Error(await readError(res));
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "isp-" + kind + "-report." + fmt;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      if (msg) {
        msg.textContent = "Отчёт isp-" + kind + "-report." + fmt + " сформирован и скачан.";
        msg.classList.add("ok");
      }
    } catch (err) {
      if (msg) {
        msg.textContent = "Ошибка экспорта: " + err.message;
        msg.classList.add("err");
      }
    }
  }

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
