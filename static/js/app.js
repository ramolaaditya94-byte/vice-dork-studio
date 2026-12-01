/* ==========================================================================
   VICE DORK // OSINT STUDIO — Interactive Frontend Controller
   ========================================================================== */

(() => {
  "use strict";

  const state = {
    user: null,
    cseConfigured: false,
    currentBuilt: null,
    selectedFiletypes: new Set(),
    activeTemplate: null,
    activeCategory: "all",
    templates: [],
    categories: [],
    operators: {},
    lastAiSuggestion: null,
    buildTimer: null,
  };

  // ---------- DOM Shortcuts ----------
  const $ = (id) => document.getElementById(id);
  const escapeHtml = (str) =>
    String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");

  // ---------- Toast Helper ----------
  function toast(message) {
    const container = $("toastContainer");
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transform = "translateY(8px)";
      el.style.transition = "all 0.25s ease";
      setTimeout(() => el.remove(), 260);
    }, 3200);
  }

  // ---------- API Fetch Helper ----------
  async function api(url, options = {}) {
    const opts = {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      credentials: "same-origin",
      ...options,
    };
    const res = await fetch(url, opts);
    let data = {};
    try {
      data = await res.json();
    } catch (_) {}
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  // ---------- Navigation & Views ----------
  function switchView(viewName) {
    document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
    const target = $(`view-${viewName}`);
    if (target) target.classList.add("active");

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });

    // Close mobile sidebar if open
    $("sidebar").classList.remove("open");

    if (viewName === "history") {
      loadHistory();
    }
  }

  function setWorkflowStep(stepNum) {
    document.querySelectorAll("#workflowSteps .wf-step").forEach((li) => {
      const s = Number(li.dataset.step);
      li.classList.remove("active", "done");
      if (s < stepNum) li.classList.add("done");
      else if (s === stepNum) li.classList.add("active");
    });
  }

  // ---------- Modals ----------
  function openModal(id) {
    $(id).classList.remove("hidden");
  }

  function closeAllModals() {
    document.querySelectorAll(".modal").forEach((m) => m.classList.add("hidden"));
  }

  // ---------- Auth State & UI ----------
  async function refreshAuth() {
    try {
      const data = await api("/api/auth/me");
      state.user = data.user;
      state.cseConfigured = Boolean(data.cse_configured);
      renderAuthHeader();
      updateHistoryGate();
      if (state.user) {
        loadHistory(true);
      } else {
        $("historyCountNav").textContent = "0";
      }
    } catch (err) {
      console.error("Auth refresh failed:", err);
    }
  }

  function renderAuthHeader() {
    const area = $("authArea");
    const scopeLabel = $("scopeBadgeLabel");

    if (state.user) {
      const initials = state.user.name
        .split(/\s+/)
        .map((p) => p[0])
        .join("")
        .toUpperCase()
        .slice(0, 2);
      area.innerHTML = `
        <div class="user-pill">
          <div class="user-avatar">${escapeHtml(initials)}</div>
          <span class="user-name" title="${escapeHtml(state.user.email)}">${escapeHtml(state.user.name)}</span>
          <button id="logoutBtn" class="btn btn-ghost btn-xs">Sign Out</button>
        </div>
      `;
      $("logoutBtn").addEventListener("click", handleLogout);
      const note = state.user.scope_note || "Authorized Scope Confirmed";
      scopeLabel.textContent = note.length > 32 ? note.slice(0, 32) + "..." : note;
      $("scopeNoteInput").value = state.user.scope_note || "";
    } else {
      area.innerHTML = `<button id="openAuthBtn" class="btn btn-gradient btn-sm">Student Sign In</button>`;
      $("openAuthBtn").addEventListener("click", () => openModal("authModal"));
      const localScope = localStorage.getItem("vicedork_scope_note");
      scopeLabel.textContent = localScope
        ? (localScope.length > 30 ? localScope.slice(0, 30) + "..." : localScope)
        : "Educational Scope Only";
      if (localScope) $("scopeNoteInput").value = localScope;
    }
  }

  async function handleDemoLogin() {
    try {
      const data = await api("/api/auth/demo-login", { method: "POST" });
      state.user = data.user;
      closeAllModals();
      renderAuthHeader();
      updateHistoryGate();
      loadHistory(true);
      toast("Signed in as TSN Security Demo Intern!");
    } catch (err) {
      toast(err.message);
    }
  }

  async function handleLogout() {
    try {
      await api("/api/auth/logout", { method: "POST" });
      state.user = null;
      renderAuthHeader();
      updateHistoryGate();
      $("historyCountNav").textContent = "0";
      toast("Signed out successfully.");
    } catch (err) {
      toast(err.message);
    }
  }

  // ---------- Form Payload Extraction & Population ----------
  function collectFormPayload() {
    return {
      site: $("f_site").value.trim(),
      exclude_sites: $("f_exclude_sites").value.trim(),
      filetypes: Array.from(state.selectedFiletypes),
      filetype_custom: $("f_filetype_custom").value.trim(),
      intitle: $("f_intitle").value.trim(),
      intitle_mode: $("f_intitle_mode").value,
      inurl: $("f_inurl").value.trim(),
      inurl_mode: $("f_inurl_mode").value,
      intext: $("f_intext").value.trim(),
      intext_mode: $("f_intext_mode").value,
      exact_phrases: $("f_exact_phrases").value.trim(),
      exact_mode: $("f_exact_mode").value,
      exclusions: $("f_exclusions").value.trim(),
      date_after: $("f_date_after").value,
      date_before: $("f_date_before").value,
      keywords: $("f_keywords").value.trim(),
    };
  }

  function applyFieldsToForm(fields, templateMeta = null) {
    resetBuilderForm(false);

    $("f_site").value = fields.site || "";
    $("f_exclude_sites").value = fields.exclude_sites || "";
    $("f_filetype_custom").value = fields.filetype_custom || "";
    $("f_intitle").value = fields.intitle || "";
    $("f_intitle_mode").value = (fields.intitle_mode || "OR").toUpperCase();
    $("f_inurl").value = fields.inurl || "";
    $("f_inurl_mode").value = (fields.inurl_mode || "OR").toUpperCase();
    $("f_intext").value = fields.intext || "";
    $("f_intext_mode").value = (fields.intext_mode || "OR").toUpperCase();
    $("f_exact_phrases").value = fields.exact_phrases || "";
    $("f_exact_mode").value = (fields.exact_mode || "AND").toUpperCase();
    $("f_exclusions").value = fields.exclusions || "";
    $("f_date_after").value = fields.date_after || "";
    $("f_date_before").value = fields.date_before || "";
    $("f_keywords").value = fields.keywords || "";

    const pillSet = new Set();
    document.querySelectorAll("#filetypePills .ext-pill").forEach((btn) => pillSet.add(btn.dataset.ext));

    const extraExts = [];
    (fields.filetypes || []).forEach((ext) => {
      const clean = String(ext).toLowerCase().replace(/^\./, "");
      if (pillSet.has(clean)) {
        state.selectedFiletypes.add(clean);
      } else if (clean) {
        extraExts.push(clean);
      }
    });
    if (extraExts.length) {
      $("f_filetype_custom").value = [fields.filetype_custom, ...extraExts].filter(Boolean).join(", ");
    }
    syncFiletypePillsUI();

    state.activeTemplate = templateMeta;
    renderActiveTemplateContext();
    $("inlineAiCard").classList.add("hidden");
    scheduleBuildQuery(true);
  }

  function resetBuilderForm(triggerBuild = true) {
    $("dorkForm").reset();
    state.selectedFiletypes.clear();
    syncFiletypePillsUI();
    state.activeTemplate = null;
    renderActiveTemplateContext();
    $("inlineAiCard").classList.add("hidden");
    if (triggerBuild) scheduleBuildQuery(true);
  }

  function syncFiletypePillsUI() {
    document.querySelectorAll("#filetypePills .ext-pill").forEach((btn) => {
      btn.classList.toggle("selected", state.selectedFiletypes.has(btn.dataset.ext));
    });
  }

  function renderActiveTemplateContext() {
    const card = $("activeTemplateCard");
    if (!state.activeTemplate) {
      card.classList.add("hidden");
      return;
    }
    const t = state.activeTemplate;
    $("tplCtxTitle").textContent = t.title;
    $("tplCtxRisk").textContent = t.risk || "Medium";
    $("tplCtxRisk").className = `risk-badge risk-${t.risk || "Medium"}`;
    $("tplCtxReveals").textContent = t.what_it_reveals || "";
    $("tplCtxWhy").textContent = t.why_it_matters || "";
    $("tplCtxFix").textContent = t.remediation || "";
    card.classList.remove("hidden");
  }

  // ---------- Live Query Assembly (Backend Canonical Engine) ----------
  function scheduleBuildQuery(immediate = false) {
    clearTimeout(state.buildTimer);
    if (immediate) {
      runBuildQuery();
    } else {
      state.buildTimer = setTimeout(runBuildQuery, 120);
    }
  }

  async function runBuildQuery() {
    const payload = collectFormPayload();
    try {
      const res = await api("/api/build-query", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      state.currentBuilt = res;
      renderBuiltQuery(res);
    } catch (err) {
      console.error("Query build error:", err);
    }
  }

  function renderBuiltQuery(res) {
    const preview = $("queryPreview");
    const alertsEl = $("validationAlerts");
    const hasQuery = Boolean(res.query);
    const hasErrors = res.errors && res.errors.length > 0;

    $("statOperators").textContent = `${res.stats.operator_count} operator${res.stats.operator_count === 1 ? "" : "s"}`;
    $("statWords").textContent = `${res.stats.word_count} / 32 words`;
    $("statChars").textContent = `${res.stats.char_count} chars`;

    if (!hasQuery) {
      preview.classList.add("empty");
      preview.innerHTML = `<span class="placeholder-text">Start filling operator fields below or select a template from the Library...</span>`;
      setWorkflowStep(1);
    } else {
      preview.classList.remove("empty");
      preview.innerHTML = res.tokens
        .map((t) => {
          if (t.operator) {
            return `<span class="tok tok-${escapeHtml(t.kind)}"><span class="tok-op">${escapeHtml(t.operator)}</span><span class="tok-val">${escapeHtml(t.value)}</span></span>`;
          }
          return `<span class="tok tok-${escapeHtml(t.kind)}">${escapeHtml(t.value)}</span>`;
        })
        .join("");
      setWorkflowStep(3);
    }

    // Alerts
    const alertHtml = [];
    (res.errors || []).forEach((e) => {
      alertHtml.push(`<div class="alert-item alert-error"><strong>Error:</strong> ${escapeHtml(e)}</div>`);
    });
    (res.warnings || []).forEach((w) => {
      alertHtml.push(`<div class="alert-item alert-warn"><strong>Note:</strong> ${escapeHtml(w)}</div>`);
    });
    alertsEl.innerHTML = alertHtml.join("");

    // Enable / Disable action buttons
    const canExecute = hasQuery && !hasErrors;
    $("openGoogleBtn").disabled = !canExecute;
    $("copyQueryBtn").disabled = !canExecute;
    $("runCseBtn").disabled = !canExecute;
    $("explainCurrentBtn").disabled = !canExecute;
    $("saveHistoryBtn").disabled = !canExecute;

    // Live Educational Operator Notes
    const notes = res.educational_notes || [];
    $("activeOpCountBadge").textContent = `${notes.length} Active`;
    const notesEl = $("liveOperatorNotes");
    if (!notes.length) {
      notesEl.innerHTML = `
        <div class="empty-note">
          <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
          <p>Enter any operator field (such as <code>site:</code>, <code>filetype:</code>, or <code>intitle:</code>) to inspect what it exposes and how defenders secure it.</p>
        </div>`;
    } else {
      notesEl.innerHTML = notes
        .map(
          (n) => `
          <div class="op-note-item">
            <div class="op-note-head">
              <strong>${escapeHtml(n.title)}</strong>
              <code>${escapeHtml(n.syntax)}</code>
            </div>
            <p>${escapeHtml(n.what_it_reveals)}</p>
            <p><strong>Security Hygiene:</strong> ${escapeHtml(n.security_hygiene)}</p>
            <div class="op-note-fix"><strong>Remediation:</strong> ${escapeHtml(n.remediation)}</div>
          </div>`
        )
        .join("");
    }
  }

  // ---------- Builder Actions: Open, Copy, Log, CSE, Explain ----------
  async function logQueryToHistory(actionType, silent = true) {
    if (!state.user || !state.currentBuilt || !state.currentBuilt.query) {
      if (!silent) {
        toast("Sign in (or click Demo Intern Login) to save query history.");
        openModal("authModal");
      }
      return;
    }
    const fields = collectFormPayload();
    try {
      await api("/api/history", {
        method: "POST",
        body: JSON.stringify({
          query_string: state.currentBuilt.query,
          category: state.activeTemplate ? state.activeTemplate.category : "custom",
          template_id: state.activeTemplate ? state.activeTemplate.id : "",
          fields,
          action_type: actionType,
          scope_target: fields.site || "unscoped",
          notes: $("f_audit_note").value.trim(),
        }),
      });
      loadHistory(true);
      if (!silent) toast("Query saved to your student history log.");
    } catch (err) {
      if (!silent) toast(err.message);
    }
  }

  async function handleOpenGoogle() {
    if (!state.currentBuilt || !state.currentBuilt.google_url) return;
    setWorkflowStep(4);
    window.open(state.currentBuilt.google_url, "_blank", "noopener,noreferrer");
    await logQueryToHistory("open_google", true);
    toast(state.user ? "Opened in Google & logged to student history." : "Opened in Google! Sign in to auto-log history.");
  }

  async function handleCopyQuery() {
    if (!state.currentBuilt || !state.currentBuilt.query) return;
    try {
      await navigator.clipboard.writeText(state.currentBuilt.query);
      setWorkflowStep(4);
      await logQueryToHistory("copy_query", true);
      toast("Escaped Google dork copied to clipboard!");
    } catch (_) {
      toast("Copy failed — select and copy directly from the terminal.");
    }
  }

  async function handleRunCse() {
    if (!state.currentBuilt || !state.currentBuilt.query) return;
    setWorkflowStep(4);
    openModal("cseModal");
    $("cseModalBody").innerHTML = `<p class="muted-text">Querying Google Custom Search JSON API...</p>`;
    try {
      const fields = collectFormPayload();
      const data = await api("/api/search/cse", {
        method: "POST",
        body: JSON.stringify({
          query: state.currentBuilt.query,
          category: state.activeTemplate ? state.activeTemplate.category : "custom",
          template_id: state.activeTemplate ? state.activeTemplate.id : "",
          fields,
          scope_target: fields.site || "",
        }),
      });

      if (!data.configured) {
        $("cseModalBody").innerHTML = `
          <div class="ai-notice-box">
            <strong>Optional API Not Configured Yet</strong><br/>
            ${escapeHtml(data.message)}
          </div>
          <div class="edu-panel">
            <h3>How to Enable on Render (2 minutes)</h3>
            <ol class="clean-list">
              <li>Create a Programmable Search Engine at <strong>programmablesearchengine.google.com</strong> (Search the entire web) and copy your <code>cx</code> ID.</li>
              <li>Enable the <strong>Custom Search API</strong> in Google Cloud Console and create an API key.</li>
              <li>In Render Dashboard &rarr; <strong>Environment</strong>, add <code>GOOGLE_CSE_API_KEY</code> and <code>GOOGLE_CSE_CX</code>.</li>
            </ol>
          </div>
          <div class="action-group right mt-md">
            <button id="cseFallbackGoogle" class="btn btn-gradient btn-sm">Open Directly in Google Instead &rarr;</button>
          </div>`;
        $("cseFallbackGoogle").addEventListener("click", () => {
          closeAllModals();
          handleOpenGoogle();
        });
        return;
      }

      if (state.user) loadHistory(true);
      const items = data.items || [];
      if (!items.length) {
        $("cseModalBody").innerHTML = `
          <div class="code-box"><div class="code-box-label">Executed Query</div><code>${escapeHtml(data.query)}</code></div>
          <p class="muted-text">0 indexed results returned for this scope — good news for exposure hygiene!</p>`;
        return;
      }

      $("cseModalBody").innerHTML = `
        <div class="code-box"><div class="code-box-label">Executed Query (~${escapeHtml(data.total_results)} estimated)</div><code>${escapeHtml(data.query)}</code></div>
        ${items
          .map(
            (it) => `
          <div class="cse-result-item">
            <a href="${escapeHtml(it.link)}" target="_blank" rel="noopener noreferrer">${escapeHtml(it.title)}</a>
            <div class="cse-result-url">${escapeHtml(it.link)}</div>
            <p class="muted-text" style="margin:0">${escapeHtml(it.snippet)}</p>
          </div>`
          )
          .join("")}`;
    } catch (err) {
      $("cseModalBody").innerHTML = `<div class="alert-item alert-error">${escapeHtml(err.message)}</div>`;
    }
  }

  async function handleExplainCurrent() {
    if (!state.currentBuilt || !state.currentBuilt.query) return;
    $("explainCurrentBtn").disabled = true;
    try {
      const res = await api("/api/ai/explain", {
        method: "POST",
        body: JSON.stringify({
          query: state.currentBuilt.query,
          active_operators: state.currentBuilt.active_operators,
        }),
      });
      $("inlineAiRisk").textContent = res.risk_signal || "Medium";
      $("inlineAiRisk").className = `risk-badge risk-${res.risk_signal || "Medium"}`;
      $("inlineAiExplanation").textContent = res.context_explanation || "";
      $("inlineAiActions").innerHTML = (res.defensive_actions || [])
        .map((a) => `<li>${escapeHtml(a)}</li>`)
        .join("");
      $("inlineAiCard").classList.remove("hidden");
      $("inlineAiCard").scrollIntoView({ behavior: "smooth", block: "nearest" });
    } catch (err) {
      toast(err.message);
    } finally {
      $("explainCurrentBtn").disabled = false;
    }
  }

  // ---------- Template Library ----------
  async function loadTemplates() {
    try {
      const q = encodeURIComponent($("librarySearch").value.trim());
      const cat = encodeURIComponent(state.activeCategory);
      const data = await api(`/api/templates?category=${cat}&q=${q}`);
      state.categories = data.categories || [];
      state.templates = data.templates || [];
      if (state.activeCategory === "all" && !$("librarySearch").value.trim()) {
        $("tplCountNav").textContent = String(data.total);
      }
      renderCategories();
      renderTemplates();
    } catch (err) {
      console.error("Templates load failed:", err);
    }
  }

  function renderCategories() {
    $("categoryChips").innerHTML = state.categories
      .map(
        (c) => `
        <button class="cat-chip ${c.id === state.activeCategory ? "active" : ""}" data-cat="${escapeHtml(c.id)}">
          ${escapeHtml(c.name)}
        </button>`
      )
      .join("");
    document.querySelectorAll("#categoryChips .cat-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.activeCategory = btn.dataset.cat;
        loadTemplates();
      });
    });
  }

  function renderTemplates() {
    const grid = $("templateGrid");
    if (!state.templates.length) {
      grid.innerHTML = `<div class="glass-card" style="grid-column:1/-1;text-align:center">No templates match your filter.</div>`;
      return;
    }

    grid.innerHTML = state.templates
      .map(
        (t) => `
        <article class="tpl-card">
          <div class="tpl-top">
            <h3 class="tpl-title">${escapeHtml(t.title)}</h3>
            <span class="risk-badge risk-${escapeHtml(t.risk)}">${escapeHtml(t.risk)}</span>
          </div>
          <div class="tpl-tags">
            ${(t.tags || []).map((tg) => `<span class="mini-tag">${escapeHtml(tg)}</span>`).join("")}
          </div>
          <div class="tpl-query">${escapeHtml(t.preview_query)}</div>
          <p class="tpl-desc">${escapeHtml(t.what_it_reveals)}</p>
          <div class="tpl-hygiene"><strong>Hygiene:</strong> ${escapeHtml(t.why_it_matters)}</div>
          <div class="tpl-actions">
            <button class="btn btn-gradient btn-sm load-tpl-btn" data-id="${escapeHtml(t.id)}">Load in Builder</button>
            <button class="btn btn-ghost btn-sm copy-tpl-btn" data-query="${escapeHtml(t.preview_query)}">Copy</button>
          </div>
        </article>`
      )
      .join("");

    grid.querySelectorAll(".load-tpl-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tpl = state.templates.find((x) => x.id === btn.dataset.id);
        if (!tpl) return;
        applyFieldsToForm(tpl.fields, tpl);
        switchView("builder");
        toast(`Loaded template: ${tpl.title}`);
      });
    });

    grid.querySelectorAll(".copy-tpl-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await navigator.clipboard.writeText(btn.dataset.query);
        toast("Template dork copied!");
      });
    });
  }

  // ---------- AI OSINT Advisor ----------
  async function handleAiSuggest() {
    const intent = $("aiIntentInput").value.trim();
    if (!intent) {
      toast("Describe an exposure topic first (e.g. 'exposed backup files').");
      return;
    }
    $("aiSuggestBtn").disabled = true;
    try {
      const res = await api("/api/ai/suggest", {
        method: "POST",
        body: JSON.stringify({ intent, current_fields: collectFormPayload() }),
      });
      state.lastAiSuggestion = res;
      $("aiEngineTag").textContent = res.engine === "local-osint-engine" ? "Local OSINT Engine" : res.engine.toUpperCase();
      $("aiResultTitle").textContent = res.title;
      $("aiResultSummary").textContent = res.summary;
      $("aiEthicalNotice").textContent = res.ethical_notice;
      $("aiResultQuery").textContent = res.built.query;
      $("aiWhyMisconfig").textContent = res.why_misconfiguration;
      $("aiRemediationList").innerHTML = (res.remediation || []).map((r) => `<li>${escapeHtml(r)}</li>`).join("");
      $("aiResultPanel").classList.remove("hidden");
    } catch (err) {
      toast(err.message);
    } finally {
      $("aiSuggestBtn").disabled = false;
    }
  }

  // ---------- Saved Student History ----------
  function updateHistoryGate() {
    const loggedIn = Boolean(state.user);
    $("historyAuthGate").classList.toggle("hidden", loggedIn);
    $("historyContent").classList.toggle("hidden", !loggedIn);
    $("historyExportActions").classList.toggle("hidden", !loggedIn);
  }

  async function loadHistory(countOnly = false) {
    updateHistoryGate();
    if (!state.user) return;
    try {
      const q = encodeURIComponent($("historySearch").value.trim());
      const starred = $("starredOnlyToggle").checked ? "1" : "0";
      const data = await api(`/api/history?q=${q}&starred=${starred}`);
      if (!q && starred === "0") {
        $("historyCountNav").textContent = String(data.count);
      }
      if (!countOnly) {
        renderHistoryList(data.history || []);
      }
    } catch (err) {
      console.error("History fetch error:", err);
    }
  }

  function renderHistoryList(items) {
    const list = $("historyList");
    if (!items.length) {
      list.innerHTML = `<div class="glass-card" style="text-align:center;color:var(--text-muted)">No saved queries match your filter yet. Build and run a query to log it automatically!</div>`;
      return;
    }

    list.innerHTML = items
      .map(
        (h) => `
        <div class="history-item" data-id="${h.id}">
          <div class="history-meta">
            <div>
              <span class="chip chip-indigo">${escapeHtml(h.category)}</span>
              <span class="chip chip-violet">${escapeHtml(h.action_type)}</span>
              ${h.scope_target ? `<span style="margin-left:6px">Scope: <strong>${escapeHtml(h.scope_target)}</strong></span>` : ""}
            </div>
            <span>${escapeHtml(h.created_at)}</span>
          </div>
          <div class="history-query">${escapeHtml(h.query_string)}</div>
          ${h.notes ? `<div class="history-note"><strong>Note:</strong> ${escapeHtml(h.notes)}</div>` : ""}
          <div class="history-actions">
            <button class="star-btn ${h.is_starred ? "starred" : ""}" data-star="${h.id}" data-val="${h.is_starred ? 1 : 0}">
              ${h.is_starred ? "★ Starred" : "☆ Star"}
            </button>
            <button class="btn btn-secondary btn-xs" data-reload="${h.id}">Load in Builder</button>
            <a class="btn btn-ghost btn-xs" href="https://www.google.com/search?q=${encodeURIComponent(h.query_string)}" target="_blank" rel="noopener noreferrer">Open Google</a>
            <button class="btn btn-ghost btn-xs" data-note="${h.id}" data-current="${escapeHtml(h.notes || "")}">Edit Note</button>
            <button class="btn btn-danger-ghost btn-xs" data-delete="${h.id}">Delete</button>
          </div>
        </div>`
      )
      .join("");

    list.querySelectorAll("[data-star]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.star;
        const nextVal = btn.dataset.val !== "1";
        await api(`/api/history/${id}`, { method: "PATCH", body: JSON.stringify({ is_starred: nextVal }) });
        loadHistory();
      });
    });

    list.querySelectorAll("[data-reload]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const item = items.find((x) => String(x.id) === btn.dataset.reload);
        if (!item) return;
        applyFieldsToForm(item.fields || {}, null);
        $("f_audit_note").value = item.notes || "";
        switchView("builder");
        toast("Reloaded query fields into Builder.");
      });
    });

    list.querySelectorAll("[data-note]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.note;
        const updated = window.prompt("Update assessment note for this logged query:", btn.dataset.current || "");
        if (updated === null) return;
        await api(`/api/history/${id}`, { method: "PATCH", body: JSON.stringify({ notes: updated }) });
        toast("Note updated.");
        loadHistory();
      });
    });

    list.querySelectorAll("[data-delete]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await api(`/api/history/${btn.dataset.delete}`, { method: "DELETE" });
        toast("History entry deleted.");
        loadHistory();
      });
    });
  }

  // ---------- Operator Reference View ----------
  async function loadOperatorsReference() {
    try {
      const data = await api("/api/operators");
      state.operators = data.operators || {};
      const grid = $("operatorReferenceGrid");
      grid.innerHTML = Object.values(state.operators)
        .map(
          (op) => `
          <div class="op-note-item">
            <div class="op-note-head">
              <strong>${escapeHtml(op.title)}</strong>
              <code>${escapeHtml(op.syntax)}</code>
            </div>
            <p>${escapeHtml(op.what_it_reveals)}</p>
            <p><strong>Why It Matters:</strong> ${escapeHtml(op.security_hygiene)}</p>
            <div class="op-note-fix"><strong>Hardening:</strong> ${escapeHtml(op.remediation)}</div>
          </div>`
        )
        .join("");
    } catch (err) {
      console.error("Operator reference error:", err);
    }
  }

  // ---------- Event Wiring ----------
  function bindEvents() {
    // Sidebar nav
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    $("mobileMenuBtn").addEventListener("click", () => $("sidebar").classList.toggle("open"));
    $("reviewCharterLink").addEventListener("click", () => switchView("hygiene"));

    // Modals close
    document.querySelectorAll("[data-close-modal]").forEach((el) => {
      el.addEventListener("click", closeAllModals);
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeAllModals();
    });

    // Scope modal
    $("scopeBadgeBtn").addEventListener("click", () => openModal("scopeModal"));
    $("saveScopeNoteBtn").addEventListener("click", async () => {
      const note = $("scopeNoteInput").value.trim();
      if (state.user) {
        try {
          const data = await api("/api/auth/scope-ack", {
            method: "POST",
            body: JSON.stringify({ scope_note: note }),
          });
          state.user = data.user;
          renderAuthHeader();
          closeAllModals();
          toast("Signed scope authorization note saved to profile.");
        } catch (err) {
          toast(err.message);
        }
      } else {
        localStorage.setItem("vicedork_scope_note", note || "Authorized Educational Scope");
        renderAuthHeader();
        closeAllModals();
        toast("Scope note saved for this browser session.");
      }
    });

    // Auth modal tabs & forms
    document.querySelectorAll(".auth-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        document.querySelectorAll(".auth-tab").forEach((t) => t.classList.remove("active"));
        tab.classList.add("active");
        const mode = tab.dataset.authTab;
        $("loginForm").classList.toggle("hidden", mode !== "login");
        $("registerForm").classList.toggle("hidden", mode !== "register");
      });
    });

    $("modalDemoLoginBtn").addEventListener("click", handleDemoLogin);
    $("gateDemoLoginBtn").addEventListener("click", handleDemoLogin);
    $("gateSignInBtn").addEventListener("click", () => openModal("authModal"));

    $("loginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("loginError").textContent = "";
      try {
        const data = await api("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({
            email: $("loginEmail").value.trim(),
            password: $("loginPassword").value,
          }),
        });
        state.user = data.user;
        closeAllModals();
        renderAuthHeader();
        updateHistoryGate();
        loadHistory(true);
        toast(`Welcome back, ${data.user.name}!`);
      } catch (err) {
        $("loginError").textContent = err.message;
      }
    });

    $("registerForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("registerError").textContent = "";
      try {
        const data = await api("/api/auth/register", {
          method: "POST",
          body: JSON.stringify({
            name: $("regName").value.trim(),
            email: $("regEmail").value.trim(),
            password: $("regPassword").value,
            scope_note: $("regScope").value.trim(),
          }),
        });
        state.user = data.user;
        closeAllModals();
        renderAuthHeader();
        updateHistoryGate();
        loadHistory(true);
        toast("Student account created & signed in!");
      } catch (err) {
        $("registerError").textContent = err.message;
      }
    });

    // Builder form inputs
    $("dorkForm").addEventListener("input", () => scheduleBuildQuery(false));
    $("dorkForm").addEventListener("change", () => scheduleBuildQuery(true));

    // Filetype pills
    document.querySelectorAll("#filetypePills .ext-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        const ext = pill.dataset.ext;
        if (state.selectedFiletypes.has(ext)) state.selectedFiletypes.delete(ext);
        else state.selectedFiletypes.add(ext);
        syncFiletypePillsUI();
        scheduleBuildQuery(true);
      });
    });

    // Builder buttons
    $("openGoogleBtn").addEventListener("click", handleOpenGoogle);
    $("copyQueryBtn").addEventListener("click", handleCopyQuery);
    $("runCseBtn").addEventListener("click", handleRunCse);
    $("explainCurrentBtn").addEventListener("click", handleExplainCurrent);
    $("saveHistoryBtn").addEventListener("click", () => logQueryToHistory("saved_bookmark", false));
    $("resetBuilderBtn").addEventListener("click", () => {
      resetBuilderForm(true);
      toast("Builder fields cleared.");
    });
    $("loadExampleBtn").addEventListener("click", () => {
      applyFieldsToForm(
        {
          site: "example.com",
          filetypes: ["pdf", "xlsx"],
          intext: "confidential, internal use only",
          intext_mode: "OR",
          exclude_sites: "www.example.com",
          date_after: "2024-01-01",
        },
        null
      );
      toast("Loaded sample exposure-awareness query.");
    });

    // Library search
    let libTimer = null;
    $("librarySearch").addEventListener("input", () => {
      clearTimeout(libTimer);
      libTimer = setTimeout(loadTemplates, 160);
    });

    // AI Advisor
    $("aiSuggestBtn").addEventListener("click", handleAiSuggest);
    $("aiIntentInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") handleAiSuggest();
    });
    document.querySelectorAll(".preset-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        $("aiIntentInput").value = chip.dataset.prompt;
        handleAiSuggest();
      });
    });
    $("applyAiToBuilderBtn").addEventListener("click", () => {
      if (!state.lastAiSuggestion) return;
      applyFieldsToForm(state.lastAiSuggestion.suggested_fields, {
        title: state.lastAiSuggestion.title,
        risk: "High",
        category: "ai_suggested",
        what_it_reveals: state.lastAiSuggestion.summary,
        why_it_matters: state.lastAiSuggestion.why_misconfiguration,
        remediation: (state.lastAiSuggestion.remediation || []).join(" "),
      });
      switchView("builder");
      toast("Applied AI-suggested operators into Builder!");
    });

    // History filters
    let histTimer = null;
    $("historySearch").addEventListener("input", () => {
      clearTimeout(histTimer);
      histTimer = setTimeout(() => loadHistory(false), 180);
    });
    $("starredOnlyToggle").addEventListener("change", () => loadHistory(false));
  }

  // ---------- Init ----------
  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    refreshAuth();
    loadTemplates();
    loadOperatorsReference();
    runBuildQuery();
  });
})();
