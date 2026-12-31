const moduleOptions = {
  sdk: {
    command: "go get ard.abcubed3.dev@v0.1.0",
    description: "ARD v1.0 manifest types, RFC 8785 JCS, ES256 did:web verification, crawler, hybrid RRF registry, federation, and enterprise policy.",
    detail: "ARD v1.0 · Zero dependencies",
    packageURL: "https://pkg.go.dev/ard.abcubed3.dev",
    sourceURL: "https://github.com/abcubed3/ard/tree/main/ard",
    sourceLabel: "ARD source",
  },
  cli: {
    command: "go install ard.abcubed3.dev/cmd/ard@v0.1.0",
    description: "Zero-dependency command-line tool to validate manifests, score domain preflight readiness, crawl catalogs, and search registries.",
    detail: "ARD v1.0 · validate · preflight · crawl · search",
    packageURL: "https://pkg.go.dev/ard.abcubed3.dev/cmd/ard",
    sourceURL: "https://github.com/abcubed3/ard/tree/main/ard/cmd/ard",
    sourceLabel: "CLI source",
  },
};

const tabs = [...document.querySelectorAll(".install-tab")];
const command = document.querySelector("#install-command");
const description = document.querySelector("#module-description");
const detail = document.querySelector("#module-detail");
const installLinks = document.querySelectorAll(".install-links a");
const docsLink = installLinks[0];
const sourceLink = installLinks[1];
const copyButton = document.querySelector("[data-copy]");
const copyStatus = document.querySelector("#copy-status");
let copyTimeout;

function announceCopy(message) {
  if (!copyStatus) return;
  copyStatus.textContent = "";
  setTimeout(() => {
    copyStatus.textContent = message;
  }, 10);
}

for (const tab of tabs) {
  tab.addEventListener("click", () => {
    const option = moduleOptions[tab.dataset.module];
    if (!option) return;
    for (const candidate of tabs) {
      const active = candidate === tab;
      candidate.classList.toggle("is-active", active);
      candidate.setAttribute("aria-selected", String(active));
      candidate.tabIndex = active ? 0 : -1;
    }
    command.textContent = option.command;
    description.textContent = option.description;
    detail.textContent = option.detail;
    if (docsLink) docsLink.href = option.packageURL;
    if (sourceLink) {
      sourceLink.href = option.sourceURL;
      sourceLink.innerHTML = `${option.sourceLabel} <span aria-hidden="true">↗</span>`;
    }
    document.querySelector("#module-panel").setAttribute("aria-labelledby", tab.id);
    copyButton.querySelector(".copy-label").textContent = "Copy";
    copyButton.setAttribute("aria-label", "Copy install command");
  });

  tab.addEventListener("keydown", (event) => {
    const currentIndex = tabs.indexOf(tab);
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
    tabs[nextIndex].click();
  });
}

copyButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(command.textContent);
    copyButton.querySelector(".copy-label").textContent = "Copied";
    copyButton.setAttribute("aria-label", "Install command copied");
    announceCopy("Install command copied to clipboard.");
    clearTimeout(copyTimeout);
    copyTimeout = setTimeout(() => {
      copyButton.querySelector(".copy-label").textContent = "Copy";
      copyButton.setAttribute("aria-label", "Copy install command");
    }, 1800);
  } catch {
    copyButton.querySelector(".copy-label").textContent = "Select";
    copyButton.setAttribute("aria-label", "Clipboard unavailable; select the command to copy");
    announceCopy("Clipboard unavailable. Select the install command to copy.");
  }
});

const menuToggle = document.querySelector(".menu-toggle");
const mainNav = document.querySelector("#main-nav");
menuToggle.addEventListener("click", () => {
  const expanded = menuToggle.getAttribute("aria-expanded") === "true";
  menuToggle.setAttribute("aria-expanded", String(!expanded));
  mainNav.classList.toggle("is-open", !expanded);
});

mainNav.addEventListener("click", (event) => {
  if (!event.target.closest("a")) return;
  menuToggle.setAttribute("aria-expanded", "false");
  mainNav.classList.remove("is-open");
});

window.addEventListener("resize", () => {
  if (window.innerWidth > 650) {
    menuToggle.setAttribute("aria-expanded", "false");
    mainNav.classList.remove("is-open");
  }
});

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && mainNav.classList.contains("is-open")) {
    menuToggle.setAttribute("aria-expanded", "false");
    mainNav.classList.remove("is-open");
    menuToggle.focus();
  }
});

const launchDemoBtn = document.querySelector("[data-launch-demo]");
const demoFrameWrap = document.querySelector("#demo-frame-wrap");
if (launchDemoBtn && demoFrameWrap) {
  launchDemoBtn.addEventListener("click", () => {
    if (!demoFrameWrap.querySelector("iframe")) {
      const iframe = document.createElement("iframe");
      iframe.src = launchDemoBtn.dataset.launchDemo;
      iframe.title = "ARD Search Studio Interactive Demo";
      iframe.loading = "eager";
      demoFrameWrap.appendChild(iframe);
    }
    demoFrameWrap.hidden = false;
    launchDemoBtn.closest(".demo-preview").hidden = true;
  });

  window.addEventListener("message", (event) => {
    if (event.origin !== window.location.origin) return;
    if (event.data && event.data.type === "ard-demo-resize" && event.data.sample === "ard-search") {
      const iframe = demoFrameWrap.querySelector("iframe");
      if (iframe && typeof event.data.height === "number" && event.data.height > 400) {
        iframe.style.height = `${Math.ceil(event.data.height)}px`;
      }
    }
  });
}

const recipeOptions = {
  search: {
    code: `# Search live registries (pass the full /search URL to --registry)
ard search --registry https://agentfinder.github.com/api/v1/search --page-size 5 "weather"
ard search --registry https://huggingface-hf-discover.hf.space/search --page-size 5 "summarize pdf"
ard search --registry https://neuronto.com/search --federation auto --page-size 5 "extract text from a pdf"`,
    note: 'From a source checkout, replace <code>ard</code> with <code>go run ./ard/cmd/ard</code>.',
  },
  preflight: {
    code: `# Score domain readiness across all 5 §5.1 mechanisms and §D.1/§D.2 conformance
ard preflight neuronto.com
ard preflight ora.ai`,
    note: "Returns JSON with readinessScore, grade, discoveryMethod, checks, and remediationSteps.",
  },
  crawl: {
    code: `# Crawl open-web manifests and follow nested sub-catalogs (depth <= 4)
ard crawl neuronto.com
ard crawl desvela.dev`,
    note: "Uses SSRF-hardened dial-time IP checks and ETag 304 caching via <code>ard.NewCrawler</code>.",
  },
  validate: {
    code: `# Download a live manifest and check RFC 8785 JCS + ARD v1.0 conformance
curl -sS https://neuronto.com/.well-known/ai-catalog.json -o /tmp/neuronto.json
ard validate /tmp/neuronto.json`,
    note: "Checks duplicate keys, canonical JCS formatting, mutually exclusive url/data, and trustManifests[].",
  },
  sdk: {
    code: `rep, err := ard.PreflightDomain(ctx, "neuronto.com", ard.PreflightOptions{})
if err != nil {
    return err
}
fmt.Printf("grade=%s score=%d valid=%v\\n", rep.Grade, rep.ReadinessScore, rep.Conformance.Valid)

res, err := ard.NewCrawler(ard.CrawlerConfig{}).CrawlDomain(ctx, "neuronto.com", "")`,
    note: "Zero external dependencies — only the Go 1.27 standard library.",
  },
};

const recipeTabs = [...document.querySelectorAll(".recipe-tab")];
const recipeCode = document.querySelector("#recipe-code");
const recipeNote = document.querySelector("#recipe-note");
const recipePanel = document.querySelector("#recipe-panel");
const recipeCopyBtn = document.querySelector("[data-copy-recipe]");
const recipeCopyStatus = document.querySelector("#recipe-copy-status");
let recipeCopyTimeout;

if (recipeTabs.length && recipeCode && recipePanel) {
  for (const tab of recipeTabs) {
    tab.addEventListener("click", () => {
      const option = recipeOptions[tab.dataset.recipe];
      if (!option) return;
      for (const candidate of recipeTabs) {
        const active = candidate === tab;
        candidate.classList.toggle("is-active", active);
        candidate.setAttribute("aria-selected", String(active));
        candidate.tabIndex = active ? 0 : -1;
      }
      recipeCode.textContent = option.code;
      if (recipeNote) recipeNote.innerHTML = option.note;
      recipePanel.setAttribute("aria-labelledby", tab.id);
      if (recipeCopyBtn) {
        recipeCopyBtn.querySelector(".copy-label").textContent = "Copy";
        recipeCopyBtn.setAttribute("aria-label", "Copy recipe snippet");
      }
    });

    tab.addEventListener("keydown", (event) => {
      const currentIndex = recipeTabs.indexOf(tab);
      const nextIndex = event.key === "ArrowRight"
        ? (currentIndex + 1) % recipeTabs.length
        : event.key === "ArrowLeft"
          ? (currentIndex - 1 + recipeTabs.length) % recipeTabs.length
          : event.key === "Home"
            ? 0
            : event.key === "End"
              ? recipeTabs.length - 1
              : -1;
      if (nextIndex < 0) return;
      event.preventDefault();
      recipeTabs[nextIndex].focus();
      recipeTabs[nextIndex].click();
    });
  }
}

if (recipeCopyBtn && recipeCode) {
  recipeCopyBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(recipeCode.textContent);
      recipeCopyBtn.querySelector(".copy-label").textContent = "Copied";
      recipeCopyBtn.setAttribute("aria-label", "Recipe snippet copied");
      if (recipeCopyStatus) {
        recipeCopyStatus.textContent = "";
        setTimeout(() => {
          recipeCopyStatus.textContent = "Recipe snippet copied to clipboard.";
        }, 10);
      }
      clearTimeout(recipeCopyTimeout);
      recipeCopyTimeout = setTimeout(() => {
        recipeCopyBtn.querySelector(".copy-label").textContent = "Copy";
        recipeCopyBtn.setAttribute("aria-label", "Copy recipe snippet");
      }, 1800);
    } catch {
      recipeCopyBtn.querySelector(".copy-label").textContent = "Select";
      if (recipeCopyStatus) {
        recipeCopyStatus.textContent = "Clipboard unavailable. Select the snippet to copy.";
      }
    }
  });
}
