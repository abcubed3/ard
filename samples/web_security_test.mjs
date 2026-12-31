import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";

const repoRoot = path.resolve(import.meta.dirname, "..");
const ardSampleAppPath = path.join(repoRoot, "samples/ard-search/web/app.js");
const ardSiteAppPath = path.join(repoRoot, "site/ard/demo/app.js");
const ardSampleStylesPath = path.join(repoRoot, "samples/ard-search/web/styles.css");
const ardSiteStylesPath = path.join(repoRoot, "site/ard/demo/styles.css");
const sharedA11yPath = path.join(repoRoot, "samples/shared/demo-a11y.css");
const ardSampleA11yPath = path.join(repoRoot, "samples/ard-search/web/demo-a11y.css");
const ardSiteA11yPath = path.join(repoRoot, "site/ard/demo/demo-a11y.css");

function makeElement(id = "") {
  return {
    id,
    innerHTML: "",
    textContent: "",
    className: "",
    value: "",
    checked: false,
    disabled: false,
    dataset: {},
    style: {},
    children: [],
    classList: {
      add() {},
      remove() {},
      toggle() {},
    },
    addEventListener() {},
    setAttribute() {},
    getAttribute() {
      return null;
    },
    append() {},
    appendChild() {},
    prepend() {},
  };
}

async function runDashboardScript(scriptPath, { search = "", origin = "http://127.0.0.1:8080", statePayload = {} } = {}) {
  const code = fs.readFileSync(scriptPath, "utf8");
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };

  const fetchCalls = [];
  const sseCalls = [];

  class FakeEventSource {
    constructor(url) {
      this.url = url;
      sseCalls.push(url);
    }
    close() {}
  }

  const fakeFetch = async (url) => {
    fetchCalls.push(url);
    return {
      ok: true,
      status: 200,
      async json() {
        return statePayload;
      },
    };
  };

  const document = {
    body: makeElement("body"),
    documentElement: { scrollHeight: 0 },
    getElementById: getEl,
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: (tag) => makeElement(tag),
  };

  const windowObj = {
    location: { origin, search },
    parent: { postMessage() {} },
    addEventListener() {},
  };

  const sandbox = {
    window: windowObj,
    document,
    URL,
    URLSearchParams,
    EventSource: FakeEventSource,
    fetch: fakeFetch,
    ResizeObserver: class {
      observe() {}
    },
    setTimeout,
    clearTimeout,
    requestAnimationFrame: (cb) => setImmediate(cb),
    console,
  };

  vm.runInNewContext(code, sandbox, { filename: scriptPath });
  await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));

  return { elements, fetchCalls, sseCalls };
}

test("mirrored static demo assets match samples byte-for-byte", () => {
  assert.equal(
    fs.readFileSync(ardSiteAppPath, "utf8"),
    fs.readFileSync(ardSampleAppPath, "utf8"),
    "site/ard/demo/app.js must match samples/ard-search/web/app.js"
  );
  assert.equal(
    fs.readFileSync(ardSiteStylesPath, "utf8"),
    fs.readFileSync(ardSampleStylesPath, "utf8"),
    "site/ard/demo/styles.css must match samples/ard-search/web/styles.css"
  );
  assert.equal(
    fs.readFileSync(ardSampleA11yPath, "utf8"),
    fs.readFileSync(sharedA11yPath, "utf8"),
    "samples/ard-search/web/demo-a11y.css must match samples/shared/demo-a11y.css"
  );
  assert.equal(
    fs.readFileSync(ardSiteA11yPath, "utf8"),
    fs.readFileSync(sharedA11yPath, "utf8"),
    "site/ard/demo/demo-a11y.css must match samples/shared/demo-a11y.css"
  );
});

test("ard-search: rejects cross-origin, protocol-relative, and non-HTTP(S) api query values", async () => {
  const blockedCases = [
    "?api=http://127.0.0.1:9999/evil",
    "?api=https://attacker.example/api",
    "?api=//attacker.example/api",
    "?api=/\\attacker.example/api",
    "?api=javascript:alert(1)",
    "?api=data:text/html,hello",
    "?api=http://[::1",
  ];

  for (const search of blockedCases) {
    const { fetchCalls, sseCalls } = await runDashboardScript(ardSampleAppPath, { search });
    assert.deepEqual(fetchCalls, ["/api/state"], `fetch for ${search}`);
    assert.deepEqual(sseCalls, ["/api/events"], `SSE for ${search}`);
  }
});

test("ard-search: allows same-origin relative and absolute api subpaths", async () => {
  const cases = [
    ["", "/api/state", "/api/events"],
    ["?api=/", "/api/state", "/api/events"],
    ["?api=/subpath", "http://127.0.0.1:8080/subpath/api/state", "http://127.0.0.1:8080/subpath/api/events"],
    ["?api=/subpath/", "http://127.0.0.1:8080/subpath/api/state", "http://127.0.0.1:8080/subpath/api/events"],
    [
      "?api=http://127.0.0.1:8080/subpath/?foo=1#bar",
      "http://127.0.0.1:8080/subpath/api/state",
      "http://127.0.0.1:8080/subpath/api/events",
    ],
  ];

  for (const [search, expectedFetch, expectedSSE] of cases) {
    const { fetchCalls, sseCalls } = await runDashboardScript(ardSampleAppPath, { search });
    assert.deepEqual(fetchCalls, [expectedFetch], `fetch for ${search}`);
    assert.deepEqual(sseCalls, [expectedSSE], `SSE for ${search}`);
  }
});

test("ard-search: escapes HTML and quotes in renderDomains, renderResults, and renderPreflight and preserves 0/false", async () => {
  const { elements } = await runDashboardScript(ardSampleAppPath, {
    statePayload: {
      policy: { federation: "auto", hybrid_private: false, max_spend_cents: 10000 },
      domains: [
        {
          domain: 'evil.example" data-xss-attr="dom',
          name: '<b data-xss-marker="dom-name">Shop</b>',
          description: `Desc 'quote' & "double"`,
          expected_mechanism: "link_header",
          crawled: true,
          entry_count: 0,
          verified_count: 0,
          depth_reached: 0,
          rejected_urns: ["<script>alert(1)</script>"],
        },
      ],
      search: {
        query: '<img src=x onerror="alert(1)">',
        federation: "auto",
        hybrid: false,
        total_found: 0,
        results: [
          {
            identifier: "urn:air:evil.example:a",
            display_name: '<b data-xss-marker="res">Result</b>',
            type: "application/mcp-server-card+json",
            url: "https://evil.example/mcp",
            version: "1.0.0",
            score: 0,
            description: "<script>bad()</script>",
            publisher_verified: false,
            attestations: ['SOC2"bad'],
          },
        ],
      },
      preflights: [
        {
          domain: "evil.example",
          readiness_score: 0,
          grade: "F",
          conformance: { valid: false },
          checks: [{ label: '<b data-xss-marker="chk">check</b>', status: "fail" }],
        },
      ],
    },
  });

  const domainHTML = elements.get("domain-grid").innerHTML;
  assert.ok(!domainHTML.includes('data-xss-attr="dom"'), "domain-grid must escape quotes");
  assert.ok(domainHTML.includes("entries: 0 · verified: 0 · depth: 0"), "numeric 0 must render as 0");
  assert.ok(!domainHTML.includes('<b data-xss-marker="dom-name">'), "domain name must be escaped");
  assert.ok(domainHTML.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));

  const resultsHTML = elements.get("results-root").innerHTML;
  assert.ok(!resultsHTML.includes('<b data-xss-marker="res">'), "result title must be escaped");
  assert.ok(resultsHTML.includes("hybrid=<code>false</code>"), "false must render as false");
  assert.ok(resultsHTML.includes("RRF 0"), "score 0 must render as 0");
  assert.ok(resultsHTML.includes("&lt;script&gt;bad()&lt;/script&gt;"));

  const preflightHTML = elements.get("preflight-root").innerHTML;
  assert.ok(!preflightHTML.includes('<b data-xss-marker="chk">'), "preflight check label must be escaped");
  assert.ok(preflightHTML.includes("conformance: false"), "conformance false must render as false");
  assert.ok(preflightHTML.includes("0/100 · Grade F"), "readiness_score 0 must render as 0");
});
