(() => {
  function resolveApiBase(raw, origin = window.location.origin) {
    const trimmed = String(raw ?? "").trim();
    if (!trimmed) return "";
    try {
      const parsed = new URL(trimmed, origin);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
      if (parsed.origin !== origin) return "";
      const path = parsed.pathname.replace(/\/+$/, "");
      return path ? parsed.origin + path : "";
    } catch {
      return "";
    }
  }

  const params = new URLSearchParams(window.location.search);
  const apiBase = resolveApiBase(params.get("api"));
  const isEmbed = params.get("embed") === "1";
  const isWasmMode = window.ARD_WASM_MODE === true || params.get("wasm") === "1";
  const wasmURL = window.ARD_WASM_URL || "./ard-search.wasm";
  const sessionID = "ard-" + Math.random().toString(36).slice(2, 10);

  if (isEmbed) {
    document.body.classList.add("is-embed");
    const postHeight = () => {
      window.parent.postMessage(
        { type: "ard-demo-resize", sample: "ard-search", height: document.documentElement.scrollHeight },
        "*"
      );
    };
    window.addEventListener("load", postHeight);
    new ResizeObserver(postHeight).observe(document.body);
  }

  const $ = (id) => document.getElementById(id);
  const callWasm = async (path, opts) => {
    const bridge = window.ardWasmBridge;
    if (!bridge) throw new Error("WASM runtime not ready");
    const body = opts && opts.body ? JSON.parse(opts.body) : {};
    let raw;
    switch (path) {
      case "/api/state": raw = await bridge.getState(); break;
      case "/api/chat": raw = await bridge.chat(body.message || ""); break;
      case "/api/policy": raw = await bridge.updatePolicy(JSON.stringify(body)); break;
      case "/api/crawl": raw = await bridge.crawl(); break;
      case "/api/preflight": raw = await bridge.preflight(); break;
      case "/api/validate": raw = await bridge.validateManifest(body.manifest || ""); break;
      case "/api/reset": raw = await bridge.reset(); break;
      default: throw new Error(`Unsupported WASM route: ${path}`);
    }
    return JSON.parse(raw);
  };
  const api = (path, opts) => {
    if (isWasmMode) return callWasm(path, opts);
    return fetch(apiBase + path, {
      headers: { "Content-Type": "application/json" },
      ...opts,
    }).then(async (res) => {
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      return data;
    });
  };

  const usd = (cents) => "$" + (Number(cents || 0) / 100).toFixed(2);
  const esc = (s) =>
    String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  const md = (s) => esc(s).replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>").replace(/`([^`]+)`/g, "<code>$1</code>");
  const shortMedia = (t) => String(t ?? "").replace("application/", "").replace("+json", "").replace("vnd.", "");

  let activeES = null;
  let activeConnError = null;
  let activeWireFilter = "all";
  let wireTotalCount = 0;

  function applyWireFilter() {
    const timeline = $("timeline");
    if (!timeline || !timeline.children) return;
    for (const row of timeline.children) {
      const proto = row.dataset ? row.dataset.protocol || "" : "";
      row.hidden = activeWireFilter !== "all" && proto !== activeWireFilter;
    }
  }

  function updateWireCount() {
    setTextIfChanged($("wire-count"), String(wireTotalCount));
  }

  function setTextIfChanged(el, text) {
    if (!el) return false;
    const next = String(text ?? "");
    if (el.textContent === next) return false;
    el.textContent = next;
    return true;
  }

  function announceStatus(msg, priority = "polite") {
    const text = String(msg ?? "").trim();
    const isAssertive = priority === "assertive" || priority === "alert";
    const el = $(isAssertive ? "alert-region" : "status-region");
    if (!el) return;
    if (!text) {
      el.textContent = "";
      return;
    }
    if (el.textContent === text) {
      el.textContent = "";
      requestAnimationFrame(() => {
        el.textContent = text;
      });
    } else {
      el.textContent = text;
    }
  }

  function setConnectionStatus(text, { isError = false } = {}) {
    const changed = setTextIfChanged($("conn-label"), text);
    if (isError) {
      if (changed || activeConnError !== text) {
        activeConnError = text;
        announceStatus(text, "assertive");
      }
    } else if (activeConnError) {
      const alertEl = $("alert-region");
      if (alertEl && alertEl.textContent === activeConnError) {
        alertEl.textContent = "";
      }
      activeConnError = null;
    }
  }

  function highlightDomain(domain) {
    const target = String(domain ?? "");
    for (const node of document.querySelectorAll(".domain-tile")) {
      if (node.dataset.domain === target) {
        node.classList.add("is-active");
        setTimeout(() => node.classList.remove("is-active"), 1000);
      }
    }
  }

  function appendEvent(ev) {
    if (ev.kind === "reset") {
      $("timeline").innerHTML = "";
      wireTotalCount = 0;
      updateWireCount();
      return;
    }
    const row = document.createElement("div");
    row.className = `ev-row is-${ev.status || "ok"}`;
    const protoKey = String(ev.protocol || "").toLowerCase();
    row.dataset.protocol = protoKey;
    row.hidden = activeWireFilter !== "all" && protoKey !== activeWireFilter;
    const proto = document.createElement("span");
    proto.className = `ev-proto p-${protoKey}`;
    proto.textContent = ev.protocol || "EVENT";
    const summary = document.createElement("span");
    summary.textContent = ev.summary || ev.kind;
    const route = document.createElement("span");
    route.className = "ev-route";
    route.textContent = `${ev.from} → ${ev.to}`;
    row.append(proto, summary, route);
    const timeline = $("timeline");
    timeline.prepend(row);
    while (timeline.children.length > 80) timeline.lastChild.remove();
    wireTotalCount = Math.min(wireTotalCount + 1, 80);
    updateWireCount();
    highlightDomain(ev.to);
    highlightDomain(ev.from);
  }

  function connectSSE() {
    if (activeES) activeES.close();
    const es = new EventSource(apiBase + "/api/events");
    activeES = es;
    es.onopen = () => {
      $("conn-dot").classList.add("is-live");
      setConnectionStatus("Live SSE Connected");
    };
    es.onmessage = (msg) => {
      try {
        appendEvent(JSON.parse(msg.data));
      } catch {
        // ignore malformed event frames
      }
    };
    es.onerror = () => {
      $("conn-dot").classList.remove("is-live");
      setConnectionStatus("Reconnecting SSE…", { isError: true });
    };
  }

  function appendChat(role, text, toolTrace) {
    const log = $("chat-log");
    const div = document.createElement("div");
    div.className = `msg msg-${role}`;
    const label = document.createElement("small");
    label.textContent = role === "user" ? "YOU" : "ARD SEARCH";
    const p = document.createElement("p");
    p.innerHTML = md(text);
    div.append(label, p);
    if (Array.isArray(toolTrace) && toolTrace.length > 0) {
      const strip = document.createElement("div");
      strip.className = "tool-strip";
      const seen = new Set();
      for (const t of toolTrace) {
        if (t.status === "done" && !seen.has(t.name)) {
          seen.add(t.name);
          const pill = document.createElement("span");
          pill.className = "tool-pill";
          pill.textContent = `✓ ${t.name}`;
          strip.appendChild(pill);
        }
      }
      if (strip.children.length) div.appendChild(strip);
    }
    log.appendChild(div);
    log.scrollTop = log.scrollHeight;
  }

  function renderDomains(domains) {
    const grid = $("domain-grid");
    grid.innerHTML = (domains || [])
      .map((d) => {
        const badge = d.discovery_method ? esc(d.discovery_method) : `expected: ${esc(d.expected_mechanism)}`;
        const stats = d.crawled
          ? `entries: ${esc(d.entry_count)} · verified: ${esc(d.verified_count)} · depth: ${esc(d.depth_reached)}${d.preflight_grade ? ` · grade: ${esc(d.preflight_grade)}` : ""}`
          : "not yet crawled";
        const attChips = (d.attestations || [])
          .map((a) => `<span class="cap-chip">${esc(a)}</span>`)
          .join("");
        const rejChips = (d.rejected_urns || [])
          .map((u) => `<span class="cap-chip is-reject">rejected: ${esc(u)}</span>`)
          .join("");
        return `<div class="domain-tile ${d.crawled ? "is-crawled" : ""}" data-domain="${esc(d.domain)}">
          <span class="tx-badge">${badge}</span>
          <strong>${esc(d.name)}</strong>
          <span class="domain-host">${esc(d.domain)}</span>
          <p>${esc(d.description)}</p>
          <div class="domain-stats">${stats}</div>
          <div class="cap-chips">${attChips}${rejChips || (!attChips ? '<span class="cap-chip">awaiting crawl</span>' : "")}</div>
        </div>`;
      })
      .join("");
  }

  function renderFacets(facets) {
    const keys = Object.keys(facets || {});
    if (keys.length === 0) return "";
    const boxes = keys
      .map((k) => {
        const buckets = (facets[k] && facets[k].buckets) || [];
        const rows = buckets
          .map((b) => `<button type="button" class="facet-row facet-btn" data-facet-query="${esc(b.value)}" title="Search for ${esc(b.value)}"><span>${esc(b.value)}</span><strong>${esc(b.count)}</strong></button>`)
          .join("");
        return `<div class="facet-box"><h4>${esc(k)}</h4>${rows || '<div class="facet-row"><span>none</span><strong>0</strong></div>'}</div>`;
      })
      .join("");
    return `<div class="facets-grid">${boxes}</div>`;
  }

  function renderResults(search, facets) {
    const root = $("results-root");
    if ((!search || !Array.isArray(search.results)) && (!facets || Object.keys(facets).length === 0)) {
      root.className = "empty-state";
      root.innerHTML = 'Run <strong>Search &quot;espresso coffee&quot;</strong> to inspect hybrid RRF ranking, §4.6 federated version reconciliation, and <code>Explore</code> facet buckets.';
      return;
    }
    root.className = "";
    let banner = "";
    let cards = "";
    let refs = "";
    if (search) {
      const peerNote = search.last_peer_traceparent
        ? ` · peer fed=<code>${esc(search.last_peer_federation)}</code>`
        : "";
      banner = `<div class="summary-banner">
        <span>Query <strong>&quot;${esc(search.query)}&quot;</strong> — <strong>${esc(search.total_found)}</strong> result(s) (fed=<code>${esc(search.federation)}</code>, hybrid=<code>${esc(search.hybrid)}</code>${peerNote})</span>
      </div>`;
      cards = (search.results || [])
        .map((r) => {
          const originBadge = r.is_private
            ? '<span class="badge badge-info">PRIVATE ERP</span>'
            : r.is_federated
              ? '<span class="badge badge-warn">FEDERATED PEER</span>'
              : '<span class="badge">PUBLIC CRAWL</span>';
          const trustBadge = r.publisher_verified
            ? '<span class="badge badge-ok">did:web VERIFIED</span>'
            : '<span class="badge badge-err">UNVERIFIED</span>';
          const atts = (r.attestations || [])
            .map((a) => `<span class="badge">${esc(a)}</span>`)
            .join("");
          return `<article class="result-card">
            <div class="result-head">
              <div>
                <span class="result-title">${esc(r.display_name)}</span>
                <span class="badge">v${esc(r.version)}</span>
                <span class="badge">${esc(shortMedia(r.type))}</span>
              </div>
              <span class="score-pill">RRF ${esc(r.score)}</span>
            </div>
            <div class="result-urn"><span>${esc(r.identifier)}</span><button type="button" class="copy-urn-btn" data-copy-urn="${esc(r.identifier)}" aria-label="Copy URN ${esc(r.identifier)}">Copy URN</button></div>
            <p class="result-desc">${esc(r.description)}</p>
            <div class="result-meta">${originBadge}${trustBadge}${r.vendor_tier ? `<span class="badge">${esc(r.vendor_tier)}</span>` : ""}${r.unit_price_text ? `<span class="badge">${esc(r.unit_price_text)}</span>` : ""}${atts}</div>
          </article>`;
        })
        .join("");
      if (!cards) {
        cards = '<div class="empty-state">No entries matched the active query and governance policy guardrails.</div>';
      }
      if (Array.isArray(search.referrals) && search.referrals.length > 0) {
        refs = `<div class="sub-card" style="margin-top:10px"><div class="sub-card-head"><strong>Peer Referrals (${esc(search.referrals.length)})</strong><span class="badge badge-info">§5.4</span></div>${search.referrals.map((ref) => `<div class="digest-line">${esc(ref.displayName)} — ${esc(ref.url)}</div>`).join("")}</div>`;
      }
    }
    root.innerHTML = banner + cards + refs + renderFacets(facets);
  }

  function renderPreflight(preflights, watchEvent) {
    const root = $("preflight-root");
    if ((!preflights || preflights.length === 0) && !watchEvent) {
      root.className = "empty-state";
      root.innerHTML = 'Run <strong>Preflight &amp; Conformance</strong> to inspect readiness scores, §D.1/§D.2 conformance findings, rejected squatted URNs, and signed <code>WatchEvent</code> diffs.';
      return;
    }
    root.className = "";
    const preHTML = (preflights || [])
      .map((p) => {
        const gradeCls = p.grade === "A" || p.grade === "B" ? "badge-ok" : p.grade === "C" ? "badge-warn" : "badge-err";
        const confValid = p.conformance ? String(p.conformance.valid) : "n/a";
        const checks = (p.checks || [])
          .map((c) => {
            const cls = c.status === "pass" ? "badge-ok" : c.status === "warn" ? "badge-warn" : "badge-err";
            return `<li class="check-item"><span>${esc(c.label)}</span><span class="badge ${cls}">${esc(String(c.status).toUpperCase())}</span></li>`;
          })
          .join("");
        const rej = (p.rejected_urns || []).length
          ? `<div class="digest-line" style="color:#9d2920">Rejected squatted (§4.5.1): ${esc(p.rejected_urns.join(", "))}</div>`
          : "";
        return `<div class="sub-card">
          <div class="sub-card-head">
            <strong>${esc(p.domain)}</strong>
            <div><span class="badge ${gradeCls}">${esc(p.readiness_score)}/100 · Grade ${esc(p.grade)}</span> <span class="badge">conformance: ${esc(confValid)}</span></div>
          </div>
          ${rej}
          <ul class="check-list">${checks}</ul>
        </div>`;
      })
      .join("");

    let watchHTML = "";
    if (watchEvent) {
      const verBadge = watchEvent.hmac_verified
        ? '<span class="badge badge-ok">HMAC VERIFIED</span>'
        : '<span class="badge badge-err">HMAC INVALID</span>';
      watchHTML = `<div class="sub-card">
        <div class="sub-card-head">
          <strong>Signed WatchEvent Diff (${esc(watchEvent.prev_version)} → ${esc(watchEvent.next_version)})</strong>
          <div>${verBadge} ${watchEvent.jws_signed ? '<span class="badge badge-info">ES256 JWS</span>' : ""}</div>
        </div>
        <div class="result-urn">${esc(watchEvent.identifier)}</div>
        <div class="digest-line">Events: ${esc((watchEvent.event_types || []).join(", "))} · Fields: ${esc((watchEvent.changed_fields || []).join(", "))}</div>
        <div class="digest-line">prev: ${esc(watchEvent.prev_digest)}</div>
        <div class="digest-line">next: ${esc(watchEvent.next_digest)}</div>
        <div class="digest-line">hmac: ${esc(watchEvent.hmac_signature)}</div>
      </div>`;
    }
    root.innerHTML = watchHTML + preHTML;
  }

  function renderState(next) {
    if (!next) return;
    setTextIfChanged($("llm-chip"), `LLM: ${next.llm_mode || "mock"}`);
    const p = next.policy || {};
    const fedVal = p.federation || "auto";
    document.querySelectorAll('input[name="federation"]').forEach((r) => {
      r.checked = r.value === fedVal;
    });
    const capText = p.max_spend_text || usd(p.max_spend_cents || 10000);
    $("spend-slider").value = p.max_spend_cents || 10000;
    setTextIfChanged($("spend-limit"), capText);
    setTextIfChanged($("policy-badge"), `cap ${capText}`);
    $("toggle-pub-verified").checked = !!p.require_publisher_verified;
    $("toggle-soc2").checked = !!p.require_soc2;
    $("toggle-hybrid").checked = !!p.hybrid_private;

    renderDomains(next.domains);
    renderResults(next.search, next.facets);
    renderPreflight(next.preflights, next.watch_event);
  }

  const tabs = [...document.querySelectorAll(".tab")];
  const tabPanels = [...document.querySelectorAll(".tab-panel")];

  function activateTab(name) {
    tabs.forEach((b) => {
      const active = b.dataset.tab === name;
      b.classList.toggle("is-active", active);
      b.setAttribute("aria-selected", String(active));
      b.tabIndex = active ? 0 : -1;
    });
    tabPanels.forEach((p) => {
      const active = p.id === `tab-${name}`;
      p.classList.toggle("is-active", active);
      p.hidden = !active;
    });
  }

  tabs.forEach((btn, currentIndex) => {
    btn.addEventListener("click", () => activateTab(btn.dataset.tab));
    btn.addEventListener("keydown", (event) => {
      if (event.altKey || event.ctrlKey || event.metaKey) return;
      const nextIndex = event.key === "ArrowRight"
        ? (currentIndex + 1) % tabs.length
        : event.key === "ArrowLeft"
          ? (currentIndex - 1 + tabs.length) % tabs.length
          : event.key === "Home"
            ? 0
            : event.key === "End"
              ? tabs.length - 1
              : -1;
      if (nextIndex < 0) return;
      event.preventDefault();
      tabs[nextIndex].focus();
      activateTab(tabs[nextIndex].dataset.tab);
    });
  });

  async function sendChat(text) {
    appendChat("user", text);
    $("chat-submit").disabled = true;
    try {
      const resp = await api("/api/chat", {
        method: "POST",
        body: JSON.stringify({ session_id: sessionID, message: text }),
      });
      appendChat("agent", resp.reply || "(done)", resp.tool_trace);
      renderState(resp.state);
      const low = text.toLowerCase();
      if (low.includes("preflight") || low.includes("conformance") || low.includes("watch") || low.includes("diff")) {
        activateTab("preflight");
      } else if (low.includes("search") || low.includes("facet") || low.includes("explore")) {
        activateTab("results");
      }
    } catch (err) {
      appendChat("agent", `Error: ${err.message}`);
    } finally {
      $("chat-submit").disabled = false;
    }
  }

  $("chat-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = $("chat-input");
    const text = input.value.trim();
    if (!text) return;
    input.value = "";
    sendChat(text);
  });
  document.querySelectorAll(".prompt-chip").forEach((c) => c.addEventListener("click", () => sendChat(c.dataset.prompt)));

  const pushPolicy = async () => {
    const selectedFed = document.querySelector('input[name="federation"]:checked');
    const next = await api("/api/policy", {
      method: "POST",
      body: JSON.stringify({
        federation: selectedFed ? selectedFed.value : "auto",
        require_publisher_verified: $("toggle-pub-verified").checked,
        require_soc2: $("toggle-soc2").checked,
        hybrid_private: $("toggle-hybrid").checked,
        max_spend_cents: Number($("spend-slider").value),
      }),
    });
    renderState(next);
  };
  document.querySelectorAll('input[name="federation"]').forEach((r) => r.addEventListener("change", pushPolicy));
  $("spend-slider").addEventListener("input", (e) => {
    $("spend-limit").textContent = usd(e.target.value);
  });
  $("spend-slider").addEventListener("change", pushPolicy);
  $("toggle-pub-verified").addEventListener("change", pushPolicy);
  $("toggle-soc2").addEventListener("change", pushPolicy);
  $("toggle-hybrid").addEventListener("change", pushPolicy);

  $("btn-crawl").addEventListener("click", async () => {
    const next = await api("/api/crawl", { method: "POST" });
    renderState(next);
    const count = (next.domains || []).filter((d) => d.crawled).length;
    announceStatus(`Crawled ${count} ARD ${count === 1 ? "domain" : "domains"}.`);
  });
  $("btn-reset").addEventListener("click", async () => {
    const next = await api("/api/reset", { method: "POST" });
    $("timeline").innerHTML = "";
    wireTotalCount = 0;
    updateWireCount();
    renderState(next);
    announceStatus("Session reset.");
  });

  const manifestPresets = {
    valid: '{"entries":[{"displayName":"Example Weather MCP","identifier":"urn:air:example.com:mcp:weather","representativeQueries":["What is the weather in Seattle?","Get the 5-day forecast"],"type":"application/mcp-server-card+json","url":"https://example.com/mcp/weather"}],"specVersion":"1.0"}',
    "broken-jcs": JSON.stringify({
      specVersion: "1.0",
      entries: [
        {
          identifier: "urn:air:example.com:agent:concierge",
          displayName: "Concierge Agent",
          type: "application/a2a-agent-card+json",
          url: "https://example.com/agent-card.json",
          representativeQueries: ["Book a hotel room", "Find flight options"],
        },
      ],
    }, null, 2),
    "url-data-conflict": '{"entries":[{"data":{"name":"Inline"},"displayName":"Conflicting Entry","identifier":"urn:air:example.com:mcp:conflict","representativeQueries":["Run conflicting entry","Test url and data validation"],"type":"application/mcp-server-card+json","url":"https://example.com/mcp/conflict"}],"specVersion":"1.0"}',
  };

  function renderValidation(res) {
    const root = $("validate-root");
    if (!root || !res || !res.report) return;
    root.className = "";
    const rep = res.report;
    const statusBadge = rep.valid
      ? '<span class="badge badge-ok">VALID</span>'
      : '<span class="badge badge-err">INVALID</span>';
    const counts = `<span class="badge">${esc(rep.errorCount)} error(s)</span> <span class="badge badge-warn">${esc(rep.warningCount)} warning(s)</span> <span class="badge badge-info">${esc(rep.infoCount)} info</span>`;
    const digestBlock = res.sha256_digest
      ? `<div class="digest-line">JCS SHA-256: <code>${esc(res.sha256_digest)}</code></div>`
      : res.canonical_error
        ? `<div class="digest-line" style="color:#9d2920">JCS error: ${esc(res.canonical_error)}</div>`
        : "";
    const findings = Array.isArray(rep.findings) && rep.findings.length
      ? `<ul class="finding-list">${rep.findings.map((f) => {
          const cls = f.level === "error" ? "badge-err" : f.level === "warning" ? "badge-warn" : "badge-info";
          return `<li class="finding-item"><div class="finding-head"><span class="badge ${cls}">${esc(String(f.level || "").toUpperCase())}</span><code>${esc(f.code)}</code><span class="finding-path">${esc(f.path)}</span></div><div>${esc(f.message)}</div></li>`;
        }).join("")}</ul>`
      : '<div class="digest-line">Zero conformance findings.</div>';
    root.innerHTML = `<div class="sub-card">
      <div class="sub-card-head"><strong>ARD v1.0 Conformance Report</strong><div>${statusBadge} ${counts}</div></div>
      ${digestBlock}
      ${findings}
    </div>`;
  }

  async function runManifestValidation({ applyCanonical = false } = {}) {
    const input = $("manifest-input");
    const root = $("validate-root");
    if (!input || !root) return;
    const raw = input.value.trim();
    if (!raw) {
      root.className = "empty-state";
      root.innerHTML = "Paste an ARD v1.0 manifest JSON object or pick a preset above.";
      return;
    }
    try {
      const res = await api("/api/validate", {
        method: "POST",
        body: JSON.stringify({ manifest: raw }),
      });
      if (applyCanonical && res.canonical_json) {
        input.value = res.canonical_json;
        announceStatus("Formatted manifest as canonical RFC 8785 JCS.");
      }
      renderValidation(res);
    } catch (err) {
      root.className = "empty-state";
      root.textContent = `Validation error: ${err.message}`;
    }
  }

  const manifestInput = $("manifest-input");
  if (manifestInput && !manifestInput.value) {
    manifestInput.value = manifestPresets.valid;
  }
  document.querySelectorAll("[data-manifest-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const preset = manifestPresets[btn.dataset.manifestPreset];
      if (!preset || !manifestInput) return;
      manifestInput.value = preset;
      runManifestValidation();
    });
  });
  const btnValidate = $("btn-validate");
  if (btnValidate) btnValidate.addEventListener("click", () => runManifestValidation());
  const btnCanon = $("btn-canonicalize");
  if (btnCanon) btnCanon.addEventListener("click", () => runManifestValidation({ applyCanonical: true }));
  const btnCopyCLI = $("btn-copy-validate-cli");
  if (btnCopyCLI) {
    btnCopyCLI.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText("ard validate manifest.json");
        announceStatus("Copied 'ard validate manifest.json' to clipboard.");
      } catch {
        announceStatus("Clipboard unavailable. Run: ard validate manifest.json");
      }
    });
  }

  const btnTour = $("btn-tour");
  if (btnTour) {
    btnTour.addEventListener("click", async () => {
      const steps = [
        "Crawl & Verify 3 Domains",
        'Search "espresso coffee" (Federated)',
        "Run Preflight & Conformance",
        "Explore Facets & Watch Diff",
      ];
      btnTour.disabled = true;
      const origLabel = btnTour.textContent;
      btnTour.textContent = "Running Tour…";
      try {
        for (const step of steps) {
          await sendChat(step);
          await new Promise((resolve) => setTimeout(resolve, 450));
        }
        announceStatus("Full ARD discovery tour complete.");
      } finally {
        btnTour.disabled = false;
        btnTour.textContent = origLabel;
      }
    });
  }

  const resultsRoot = $("results-root");
  if (resultsRoot) {
    resultsRoot.addEventListener("click", async (event) => {
      const target = event.target && typeof event.target.closest === "function" ? event.target : null;
      if (!target) return;
      const urnBtn = target.closest("[data-copy-urn]");
      if (urnBtn) {
        const urn = urnBtn.dataset.copyUrn || "";
        try {
          await navigator.clipboard.writeText(urn);
          urnBtn.textContent = "Copied";
          announceStatus(`Copied ${urn} to clipboard.`);
          setTimeout(() => {
            urnBtn.textContent = "Copy URN";
          }, 1500);
        } catch {
          announceStatus(`Clipboard unavailable for ${urn}.`);
        }
        return;
      }
      const facetBtn = target.closest("[data-facet-query]");
      if (facetBtn) {
        const q = facetBtn.dataset.facetQuery || "";
        if (q) sendChat(`Search "${q}"`);
      }
    });
  }

  document.querySelectorAll("[data-wire-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeWireFilter = btn.dataset.wireFilter || "all";
      document.querySelectorAll("[data-wire-filter]").forEach((b) => {
        b.classList.toggle("is-active", b === btn);
      });
      applyWireFilter();
    });
  });

  if (typeof document.addEventListener === "function") {
    document.addEventListener("keydown", (event) => {
      if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return;
      const active = document.activeElement;
      const tag = active && active.tagName ? active.tagName.toUpperCase() : "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || (active && active.isContentEditable)) return;
      const chatInput = $("chat-input");
      if (chatInput && typeof chatInput.focus === "function") {
        event.preventDefault();
        chatInput.focus();
      }
    });
  }

  async function bootWasm() {
    setConnectionStatus("Loading Go WASM…");
    if (typeof Go === "undefined") {
      throw new Error("wasm_exec.js not loaded");
    }
    const go = new Go();
    const ready = new Promise((resolve) => {
      window.addEventListener("ard-wasm-ready", resolve, { once: true });
    });
    let result;
    if (WebAssembly.instantiateStreaming) {
      try {
        result = await WebAssembly.instantiateStreaming(fetch(wasmURL), go.importObject);
      } catch {
        const buf = await (await fetch(wasmURL)).arrayBuffer();
        result = await WebAssembly.instantiate(buf, go.importObject);
      }
    } else {
      const buf = await (await fetch(wasmURL)).arrayBuffer();
      result = await WebAssembly.instantiate(buf, go.importObject);
    }
    go.run(result.instance);
    await ready;
    $("conn-dot").classList.add("is-live");
    setConnectionStatus("In-Browser Go WASM");
    window.ardWasmBridge.onEvent((raw) => {
      try {
        appendEvent(JSON.parse(raw));
      } catch {
        // ignore malformed event frames
      }
    });
    const s = await api("/api/state");
    renderState(s);
  }

  if (isWasmMode) {
    bootWasm().catch((err) => {
      setConnectionStatus("WASM failed: " + err.message, { isError: true });
    });
  } else {
    api("/api/state")
      .then((s) => {
        renderState(s);
        connectSSE();
      })
      .catch((err) => {
        setConnectionStatus("Backend unreachable: " + err.message, { isError: true });
      });
  }
})();
