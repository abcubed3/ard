(() => {
  "use strict";

  const REGISTRY_KEY = Symbol.for("ard.abcubed3.dev.webmcp.registered");
  const modelContext =
    (typeof document !== "undefined" && document.modelContext) ||
    (typeof navigator !== "undefined" && navigator.modelContext) ||
    null;

  if (!modelContext || typeof modelContext.registerTool !== "function") {
    return;
  }

  if (document[REGISTRY_KEY]) {
    return;
  }
  document[REGISTRY_KEY] = true;

  const registrationController = new AbortController();
  const registeredNames = [];
  let copyTimeout;

  function text(node) {
    return node ? node.textContent.replace(/\s+/g, " ").trim() : "";
  }

  function cleanLabel(node) {
    return text(node).replace(/[→↗↓]+$/, "").trim();
  }

  function metaContent(name) {
    const el = document.querySelector(`meta[name="${name}"]`);
    return el ? (el.getAttribute("content") || "").trim() : "";
  }

  function extractVersion() {
    const command = text(document.querySelector("#install-command"));
    const match = command.match(/@(v[^\s]+)/);
    return match ? match[1] : null;
  }

  function inferPathFromUrl(url) {
    if (!url) return null;
    const treeMarker = "/tree/main/";
    const blobMarker = "/blob/main/";
    const tIdx = url.indexOf(treeMarker);
    if (tIdx !== -1) return url.slice(tIdx + treeMarker.length).replace(/\/+$/, "") || null;
    const bIdx = url.indexOf(blobMarker);
    if (bIdx !== -1) return url.slice(bIdx + blobMarker.length).replace(/\/+$/, "") || null;
    return null;
  }

  function toToolResult(payload) {
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(payload, null, 2),
        },
      ],
    };
  }

  function getScrollBehavior() {
    if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
      return window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";
    }
    return "smooth";
  }

  function closeMobileNav() {
    const menuToggle = document.querySelector(".menu-toggle");
    const mainNav = document.querySelector("#main-nav");
    if (menuToggle) {
      menuToggle.setAttribute("aria-expanded", "false");
    }
    if (mainNav) {
      mainNav.classList.remove("is-open");
    }
  }

  function announceCopy(message) {
    const copyStatus = document.querySelector("#copy-status");
    if (!copyStatus) return;
    copyStatus.textContent = "";
    setTimeout(() => {
      copyStatus.textContent = message;
    }, 10);
  }

  function readLinks(selector) {
    return [...document.querySelectorAll(selector)].map((link) => ({
      label: cleanLabel(link),
      url: link.getAttribute("href") || "",
    }));
  }

  function activeModuleName() {
    const activeTab = document.querySelector(".install-tab.is-active");
    return activeTab ? activeTab.dataset.module || "sdk" : "sdk";
  }

  function collectPackages() {
    const featured = [...document.querySelectorAll(".capability-card")].map((card) => {
      const topSpans = card.querySelectorAll(".capability-top span");
      return {
        files: text(topSpans[0]),
        title: text(card.querySelector("h3")),
        summary: text(card.querySelector("p")),
        linkLabel: cleanLabel(card.querySelector(".capability-link")),
        url: card.getAttribute("href") || "",
      };
    });

    const additional = [...document.querySelectorAll(".capabilities-foot a")].map((link) => {
      const url = link.getAttribute("href") || "";
      return {
        files: inferPathFromUrl(url),
        title: cleanLabel(link),
        summary: "",
        linkLabel: cleanLabel(link),
        url,
      };
    });

    return [...featured, ...additional];
  }

  function collectFlow() {
    const steps = [...document.querySelectorAll(".journey-step")].map((stepEl) => {
      const num = parseInt(text(stepEl.querySelector(".journey-number")), 10);
      const link = stepEl.querySelector("a");
      return {
        step: Number.isNaN(num) ? null : num,
        stage: text(stepEl.querySelector(".journey-tag")),
        title: text(stepEl.querySelector("h3")),
        summary: text(stepEl.querySelector("p")),
        file: cleanLabel(link),
        url: link ? link.getAttribute("href") || "" : "",
      };
    });

    const noteEl = document.querySelector(".journey-note");
    const noteLink = noteEl ? noteEl.querySelector("a") : null;
    return {
      steps,
      note: noteEl ? text(noteEl.querySelector("p")) : "",
      guideUrl: noteLink ? noteLink.getAttribute("href") || "" : "",
    };
  }

  const validModules = new Set(["sdk", "cli"]);
  const validSections = new Set(["top", "capabilities", "journey", "production", "live-demo", "get-started"]);

  const tools = [
    {
      name: "ard_get_sdk_overview",
      description:
        "Return an overview of the ARD for Go SDK (ard.abcubed3.dev), including version metadata, Go import info, active install target, governance highlights, and key documentation links.",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: true,
      },
      execute: async () => {
        const governanceHighlights = [...document.querySelectorAll(".production-list article")].map(
          (item) => ({
            title: text(item.querySelector("h3")),
            summary: text(item.querySelector("p")),
            tag: text(item.querySelector(".production-code")),
          })
        );

        const facts = [...document.querySelectorAll(".hero-facts span")].map((span) => text(span));

        return toToolResult({
          title: document.title || "",
          description: metaContent("description"),
          specVersion: text(document.querySelector(".eyebrow-version")),
          moduleVersion: extractVersion(),
          activeModule: activeModuleName(),
          goImport: metaContent("go-import"),
          goSource: metaContent("go-source"),
          installCommand: text(document.querySelector("#install-command")),
          facts,
          governanceHighlights,
          links: {
            start: readLinks(".start-links a"),
            production: readLinks(".production-intro a"),
            journeyNote: readLinks(".journey-note a"),
            footer: readLinks(".footer-links a"),
          },
        });
      },
    },
    {
      name: "ard_list_packages",
      description:
        "List ARD Go SDK capabilities and source files, optionally filtered by a case-insensitive query string.",
      inputSchema: {
        type: "object",
        properties: {
          query: {
            type: "string",
            description: "Optional case-insensitive filter matched against file names, title, and summary.",
          },
        },
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: true,
      },
      execute: async (input = {}) => {
        const rawQuery = typeof input.query === "string" ? input.query.trim() : "";
        const q = rawQuery.toLowerCase();
        const allPackages = collectPackages();
        const packages = q
          ? allPackages.filter((pkg) =>
              [pkg.files, pkg.title, pkg.summary, pkg.linkLabel]
                .filter(Boolean)
                .some((field) => field.toLowerCase().includes(q))
            )
          : allPackages;

        return toToolResult({
          count: packages.length,
          query: rawQuery || null,
          packages,
        });
      },
    },
    {
      name: "ard_get_protocol_flow",
      description:
        "Return the 4-step ARD discovery pipeline from crawling to federated search, optionally filtered by step number or stage.",
      inputSchema: {
        type: "object",
        properties: {
          step: {
            type: "integer",
            minimum: 1,
            maximum: 4,
            description: "Optional step number (1-4) to return.",
          },
          stage: {
            type: "string",
            description: "Optional case-insensitive filter matched against stage tag, title, summary, or file link.",
          },
        },
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: true,
      },
      execute: async (input = {}) => {
        const flow = collectFlow();
        let steps = flow.steps;

        if (Number.isInteger(input.step)) {
          steps = steps.filter((s) => s.step === input.step);
        }

        const rawStage = typeof input.stage === "string" ? input.stage.trim() : "";
        if (rawStage) {
          const st = rawStage.toLowerCase();
          steps = steps.filter((s) =>
            [s.stage, s.title, s.summary, s.file]
              .filter(Boolean)
              .some((field) => field.toLowerCase().includes(st))
          );
        }

        return toToolResult({
          count: steps.length,
          steps,
          note: flow.note,
          guideUrl: flow.guideUrl,
        });
      },
    },
    {
      name: "ard_select_install_module",
      description:
        "Select an ARD Go install target (\"sdk\" or \"cli\") to inspect its go command and metadata, switching the active tab in the install panel.",
      inputSchema: {
        type: "object",
        properties: {
          module: {
            type: "string",
            enum: ["sdk", "cli"],
            description: "Install target to select: \"sdk\" or \"cli\".",
          },
          scrollIntoView: {
            type: "boolean",
            description: "When true, scroll the install section into view.",
          },
        },
        required: ["module"],
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: false,
      },
      execute: async (input = {}) => {
        const mod = typeof input.module === "string" ? input.module : "";
        if (!validModules.has(mod)) {
          throw new Error(`Invalid module "${mod}". Expected one of: sdk, cli.`);
        }

        const tab = document.querySelector(`.install-tab[data-module="${mod}"]`);
        if (tab && typeof tab.click === "function") {
          tab.click();
        }

        if (input.scrollIntoView) {
          const sectionEl = document.querySelector("#get-started");
          if (sectionEl && typeof sectionEl.scrollIntoView === "function") {
            sectionEl.scrollIntoView({ behavior: getScrollBehavior(), block: "start" });
          }
        }

        const modulePaths = {
          sdk: "ard.abcubed3.dev",
          cli: "ard.abcubed3.dev/cmd/ard",
        };
        const fallbackSourceUrls = {
          sdk: "https://github.com/abcubed3/ard/tree/main/ard",
          cli: "https://github.com/abcubed3/ard/tree/main/ard/cmd/ard",
        };
        const installLinks = document.querySelectorAll(".install-links a");
        const packageUrl = installLinks[0] ? installLinks[0].getAttribute("href") || "" : "";
        const sourceUrl = installLinks[1]
          ? installLinks[1].getAttribute("href") || fallbackSourceUrls[mod]
          : fallbackSourceUrls[mod];

        return toToolResult({
          module: mod,
          modulePath: modulePaths[mod],
          command: text(document.querySelector("#install-command")),
          description: text(document.querySelector("#module-description")),
          detail: text(document.querySelector("#module-detail")),
          packageUrl,
          sourceUrl,
          uiTabSelected: Boolean(tab),
        });
      },
    },
    {
      name: "ard_copy_install_command",
      description:
        "Optionally switch to the \"sdk\" or \"cli\" install tab, scroll to the install section, and copy the Go install command to the clipboard when available.",
      inputSchema: {
        type: "object",
        properties: {
          module: {
            type: "string",
            enum: ["sdk", "cli"],
            description: "Optional install target tab to activate before copying.",
          },
        },
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: false,
      },
      execute: async (input = {}) => {
        if (validModules.has(input.module)) {
          const tab = document.querySelector(`.install-tab[data-module="${input.module}"]`);
          if (tab && typeof tab.click === "function") {
            tab.click();
          }
        }

        const sectionEl = document.querySelector("#get-started");
        if (sectionEl && typeof sectionEl.scrollIntoView === "function") {
          sectionEl.scrollIntoView({ behavior: getScrollBehavior(), block: "start" });
        }

        const mod = activeModuleName();
        const command = text(document.querySelector("#install-command"));
        const copyButton = document.querySelector("[data-copy]");

        if (
          command &&
          typeof navigator !== "undefined" &&
          navigator.clipboard &&
          typeof navigator.clipboard.writeText === "function"
        ) {
          try {
            await navigator.clipboard.writeText(command);
            if (copyButton) {
              const label = copyButton.querySelector(".copy-label");
              if (label) label.textContent = "Copied";
              copyButton.setAttribute("aria-label", "Install command copied");
              clearTimeout(copyTimeout);
              copyTimeout = setTimeout(() => {
                if (label) label.textContent = "Copy";
                copyButton.setAttribute("aria-label", "Copy install command");
              }, 1800);
            }
            announceCopy("Install command copied to clipboard.");
            return toToolResult({
              module: mod,
              command,
              copied: true,
              message: "Install command copied to clipboard.",
            });
          } catch {
            // Fall through to graceful non-copied response.
          }
        }

        return toToolResult({
          module: mod,
          command,
          copied: false,
          message: "Clipboard unavailable; use the returned command directly.",
        });
      },
    },
    {
      name: "ard_navigate_section",
      description:
        "Scroll the ARD page to a named section and update the URL hash.",
      inputSchema: {
        type: "object",
        properties: {
          section: {
            type: "string",
            enum: ["top", "capabilities", "journey", "production", "live-demo", "get-started"],
            description: "Section identifier to scroll into view.",
          },
        },
        required: ["section"],
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: false,
      },
      execute: async (input = {}) => {
        const section = typeof input.section === "string" ? input.section : "";
        if (!validSections.has(section)) {
          throw new Error(`Invalid section "${section}". Expected one of: ${[...validSections].join(", ")}.`);
        }

        closeMobileNav();

        const targetEl =
          section === "top" ? document.querySelector("main") || document.body : document.getElementById(section);

        const behavior = getScrollBehavior();
        if (section === "top" && typeof window !== "undefined" && typeof window.scrollTo === "function") {
          window.scrollTo({ top: 0, behavior });
        } else if (targetEl && typeof targetEl.scrollIntoView === "function") {
          targetEl.scrollIntoView({ behavior, block: "start" });
        }

        try {
          if (typeof history !== "undefined" && typeof history.replaceState === "function") {
            const nextUrl = section === "top" ? window.location.pathname + window.location.search : `#${section}`;
            history.replaceState(null, "", nextUrl);
          }
        } catch {
          // Ignore history errors in restricted contexts.
        }

        const heading = targetEl
          ? text(targetEl.querySelector("h1, h2"))
          : text(document.querySelector("h1"));
        const summary = targetEl ? text(targetEl.querySelector("p")) : "";

        return toToolResult({
          section,
          heading,
          summary,
        });
      },
    },
    {
      name: "ard_list_live_endpoints",
      description:
        "Return a curated list of live public ARD v1.0 registries and publishers for testing ard search, preflight, crawl, and validate commands.",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: true,
      },
      execute: async () =>
        toToolResult({
          specReference: "https://agenticresourcediscovery.org/ref_implementations/",
          endpoints: [
            {
              name: "GitHub Agent Finder",
              domain: null,
              searchUrl: "https://agentfinder.github.com/api/v1/search",
              notes: "Search registry only (no /.well-known/* manifest)",
            },
            {
              name: "Hugging Face Discover",
              domain: null,
              searchUrl: "https://huggingface-hf-discover.hf.space/search",
              notes: "Search registry only (no /.well-known/* manifest)",
            },
            {
              name: "Neuronto",
              domain: "neuronto.com",
              searchUrl: "https://neuronto.com/search",
              notes: "Publisher + federated registry (ai-catalog.json & ard.json, nested crawl)",
            },
            {
              name: "Ora Directory",
              domain: "ora.ai",
              searchUrl: "https://ora.ai/api/ard/search",
              notes: "Publisher + registry",
            },
            {
              name: "Desvela",
              domain: "desvela.dev",
              searchUrl: "https://registry.desvela.dev/search",
              notes: "Publisher + registry",
            },
            {
              name: "Nevermined",
              domain: "api.live.nevermined.app",
              searchUrl: null,
              notes: "Publisher with nested sub-catalogs",
            },
            {
              name: "ARD for Go",
              domain: "ard.abcubed3.dev",
              searchUrl: null,
              manifestUrl: "https://ard.abcubed3.dev/.well-known/ai-catalog.json",
              notes: "Project catalog describing Go SDK, ard CLI, and WASM demo",
            },
          ],
        }),
    },
  ];

  async function registerTool(tool) {
    try {
      await modelContext.registerTool(tool, { signal: registrationController.signal });
      registeredNames.push(tool.name);
    } catch (error) {
      if (error instanceof TypeError) {
        try {
          await modelContext.registerTool(tool);
          registeredNames.push(tool.name);
          return;
        } catch (retryError) {
          console.warn(`[webmcp] Failed to register tool "${tool.name}":`, retryError);
          return;
        }
      }
      console.warn(`[webmcp] Failed to register tool "${tool.name}":`, error);
    }
  }

  for (const tool of tools) {
    void registerTool(tool);
  }

  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("pagehide", () => {
      registrationController.abort();
      if (typeof modelContext.unregisterTool === "function") {
        for (const name of registeredNames) {
          try {
            modelContext.unregisterTool(name);
          } catch {
            // Ignore teardown errors.
          }
        }
      }
    });
  }
})();
