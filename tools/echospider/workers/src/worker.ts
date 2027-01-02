import { chromium, Browser, BrowserContext, Page } from "playwright";
import * as crypto from "crypto";
import * as fs from "fs";

type Role = string;

interface Args {
  baseUrl: string;
  role: Role;
  plugin: string;
  version: string;
  username?: string;
  password?: string;
  out: string;
  path: string;
  budgetMs: number;
  frontierFile?: string;
}

interface EventRecord {
  schema_version: "1.0.0";
  event_id: string;
  event_type: string;
  plugin_slug: string;
  plugin_version: string;
  role: Role;
  observed_at: string;
  provenance: Record<string, unknown>;
  data: Record<string, unknown>;
  fingerprint?: string;
}

interface ExtractedPage {
  url: string;
  path: string;
  title: string;
  skeleton: string;
  bodyLength: number;
  forms: Array<{
    id: string;
    action: string;
    method: string;
    fields: Array<{tag: string; name: string; type: string; value: string}>;
  }>;
  nonces: Array<{name: string; value: string; source: string}>;
  links: string[];
}

function parseArgs(): Args {
  const args = process.argv.slice(2);
  const map: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith("--") && i + 1 < args.length) {
      map[args[i].slice(2)] = args[i + 1];
      i++;
    }
  }
  return {
    baseUrl: (map["base-url"] || "http://localhost:8089").replace(/\/$/, ""),
    role: (map["role"] || "anonymous") as Role,
    plugin: map["plugin"] || "unknown",
    version: map["version"] || "0.0.0",
    // H3: credentials arrive via env (daemon sets ECHOSPIDER_WORKER_*);
    // argv copies accepted for manual runs only.
    username: process.env.ECHOSPIDER_WORKER_USERNAME || map["username"],
    password: process.env.ECHOSPIDER_WORKER_PASSWORD || map["password"],
    out: map["out"] || "events.jsonl",
    path: map["path"] || "/",
    budgetMs: Number(map["budget-ms"] || "60000"),
    frontierFile: map["frontier-file"],
  };
}

function validRole(role: string): boolean {
  return ["anonymous", "subscriber", "contributor", "author", "editor",
    "administrator", "customer", "shop_manager"].includes(role) ||
    /^custom:[a-z0-9][a-z0-9_-]{0,62}$/.test(role);
}

function validateLocalBaseUrl(raw: string): URL {
  const parsed = new URL(raw);
  const host = parsed.hostname.toLowerCase();
  const allowed = ["localhost", "127.0.0.1", "::1", "wordpress", "wp", "db", "mariadb"]
    .includes(host) || host.endsWith(".sandbox.local") || host.endsWith(".test");
  if (!allowed || (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("base URL must be an allowlisted local sandbox URL");
  }
  return parsed;
}

function localPath(value: string): string | null {
  if (!value.startsWith("/") || value.startsWith("//") ||
      /[\r\n\x00]/.test(value)) return null;
  let decoded = value;
  for (let i = 0; i < 4; i++) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch {
      return null;
    }
  }
  if (decoded.includes("\\") || decoded.includes("#") ||
      decoded.startsWith("//") ||
      decoded.split("?")[0].split("/").some((part) => part === "." || part === "..") ||
      /[\x00-\x1f\x7f]/.test(decoded)) return null;
  return value;
}

function readFrontier(path?: string): string[] {
  if (!path || !fs.existsSync(path)) return [];
  const stat = fs.statSync(path);
  if (!stat.isFile() || stat.size > 1024 * 1024) {
    throw new Error("frontier input exceeds local size budget");
  }
  const parsed = JSON.parse(fs.readFileSync(path, "utf8"));
  if (!Array.isArray(parsed)) throw new Error("frontier input must be an array");
  return parsed.slice(0, 100).filter((value): value is string =>
    typeof value === "string" && value.length <= 2048);
}

// H3: nonce values are live credentials (12h WP tick). Record presence
// plus a short fingerprint only; never persist the usable value.
function redactNonce(value: string): string {
  if (!value) return "";
  return "sha256:" + crypto.createHash("sha256").update(value).digest("hex").slice(0, 16);
}

function sha256(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function canonicalJSON(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (Array.isArray(value)) return "[" + value.map(canonicalJSON).join(",") + "]";
  if (typeof value === "object") {
    const keys = Object.keys(value as Record<string, unknown>).sort();
    return "{" + keys.map((k) =>
      JSON.stringify(k) + ":" +
      canonicalJSON((value as Record<string, unknown>)[k])).join(",") + "}";
  }
  return JSON.stringify(value) ?? "null";
}

function eventSource(provenance: Record<string, unknown>): string {
  return typeof provenance.source === "string" ? provenance.source : "";
}

function eventIdentityKey(event: EventRecord): string {
  return [
    event.plugin_slug, event.plugin_version, event.role, event.event_type,
    event.fingerprint || "", sha256(canonicalJSON(event.data)),
    eventSource(event.provenance),
  ].join("\x00");
}

function mintEventID(
  event: Pick<EventRecord, "plugin_slug" | "plugin_version" | "role" |
    "event_type" | "data" | "provenance" | "fingerprint">,
  occurrence: number
): string {
  return sha256(canonicalJSON({
    plugin_slug: event.plugin_slug,
    plugin_version: event.plugin_version,
    role: event.role,
    event_type: event.event_type,
    fingerprint: event.fingerprint || "",
    payload_hash: sha256(canonicalJSON(event.data)),
    source: eventSource(event.provenance),
    occurrence,
  })).slice(0, 24);
}

// finalizeEventIDs assigns reproducible ids to a completed event slice by
// sorting on the identity key (mirrors Python assign_event_ids / Go
// finalizeEventIDs). seed carries counts from a prior stream file so
// restarts/appends continue the occurrence sequence.
function finalizeEventIDs(events: EventRecord[], seed = new Map<string, number>()): EventRecord[] {
  const counts = new Map(seed);
  const order = events.map((e, i) => ({ e, i }))
    .sort((a, b) => {
      const ka = eventIdentityKey(a.e), kb = eventIdentityKey(b.e);
      return ka < kb ? -1 : ka > kb ? 1 : a.i - b.i;
    });
  for (const { e } of order) {
    const key = eventIdentityKey(e);
    const occurrence = counts.get(key) || 0;
    e.event_id = mintEventID(e, occurrence);
    counts.set(key, occurrence + 1);
  }
  return events;
}

function seedFromFile(path: string): Map<string, number> {
  const counts = new Map<string, number>();
  if (!fs.existsSync(path)) return counts;
  for (const line of fs.readFileSync(path, "utf8").split("\n")) {
    if (!line.trim()) continue;
    try {
      const e = JSON.parse(line) as EventRecord;
      const k = eventIdentityKey(e);
      counts.set(k, (counts.get(k) || 0) + 1);
    } catch { /* skip malformed prior lines */ }
  }
  return counts;
}

function makeEvent(
  args: Args,
  eventType: string,
  data: Record<string, unknown>,
  provenance: Record<string, unknown>,
  fingerprint?: string
): EventRecord {
  // event_id is assigned at finalization (finalizeEventIDs) from the
  // completed stream -- never from a process-local counter.
  return {
    schema_version: "1.0.0",
    event_id: "",
    event_type: eventType,
    plugin_slug: args.plugin,
    plugin_version: args.version,
    role: args.role,
    observed_at: new Date().toISOString(),
    provenance,
    data,
    fingerprint,
  };
}

async function login(page: Page, args: Args): Promise<void> {
  if (args.role === "anonymous" || !args.username) {
    if (args.role !== "anonymous") {
      throw new Error(`credentials missing for role ${args.role}`);
    }
    return;
  }
  if (!args.password) throw new Error(`password missing for role ${args.role}`);
  await page.goto(`${args.baseUrl}/wp-login.php`, { waitUntil: "domcontentloaded" });
  await page.fill("#user_login", args.username);
  await page.fill("#user_pass", args.password || "");
  await page.click("#wp-submit");
  await page.waitForLoadState("domcontentloaded");
  if (new URL(page.url()).pathname.endsWith("/wp-login.php")) {
    throw new Error(`login was not verified for role ${args.role}`);
  }
}

async function extractPage(page: Page): Promise<ExtractedPage> {
  return page.evaluate<ExtractedPage>(() => {
    const forms = Array.from(document.querySelectorAll("form")).map((form: any) => {
      const fields = Array.from(
        form.querySelectorAll("input, select, textarea, button")
      ).map((el: any) => ({
        tag: el.tagName.toLowerCase(),
        name: el.getAttribute("name") || "",
        type: el.getAttribute("type") || "",
        value: el.getAttribute("value") || "",
      }));
      return {
        id: form.getAttribute("id") || "",
        action: form.getAttribute("action") || "",
        method: (form.getAttribute("method") || "get").toLowerCase(),
        fields,
      };
    });

    const nonces: ExtractedPage["nonces"] = [];
    document.querySelectorAll("input[type=hidden]").forEach((el: any) => {
      const name = el.getAttribute("name") || "";
      const value = el.getAttribute("value") || "";
      if (/nonce/i.test(name) || /nonce/i.test(el.getAttribute("id") || "")) {
        nonces.push({ name, value, source: "hidden_input" });
      }
    });
    document.querySelectorAll("[data-nonce]").forEach((el: any) => {
      nonces.push({
        name: el.getAttribute("id") || "data-nonce",
        value: el.getAttribute("data-nonce") || "",
        source: "data_attribute",
      });
    });
    const globals = window as any;
    for (const [objectName, property] of [
      ["wpApiSettings", "nonce"], ["wpRestSettings", "nonce"],
      ["wpApiSettings", "root"],
    ]) {
      const value = globals[objectName]?.[property];
      if (typeof value === "string" && /nonce/i.test(property) && value) {
        nonces.push({name: `${objectName}.${property}`, value,
          source: "localized_script_global"});
      }
    }
    document.querySelectorAll("script:not([src])").forEach((script: any) => {
      const text = script.textContent || "";
      const pattern = /["']([A-Za-z0-9_-]*nonce[A-Za-z0-9_-]*)["']\s*:\s*["']([^"'<>]{8,})["']/gi;
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(text)) !== null && nonces.length < 50) {
        nonces.push({name: match[1], value: match[2],
          source: "inline_script"});
      }
    });

    const links = Array.from(document.querySelectorAll("a[href]"))
      .map((el: any) => el.getAttribute("href") || "")
      .map((href: string) => {
        try {
          const link = new URL(href, location.href);
          return link.origin === location.origin ? link.pathname : "";
        } catch { return ""; }
      }).filter(Boolean).slice(0, 100);

    const skeleton = Array.from(document.querySelectorAll("body *"))
      .slice(0, 500)
      .map((el: any) => el.tagName.toLowerCase() + (el.id ? "#" + el.id : ""))
      .join("|");

    return {
      url: location.origin + location.pathname,
      path: location.pathname,
      query_keys: Array.from(new URLSearchParams(location.search).keys()),
      title: document.title,
      forms,
      nonces,
      skeleton,
      bodyLength: document.body ? document.body.innerHTML.length : 0,
      links,
    };
  });
}

function emitPageObservations(
  args: Args,
  extracted: any,
  emit: (event: EventRecord) => void
): string {
  const skeletonHash = sha256(String(extracted.skeleton || ""));
  const stateFingerprint = sha256(JSON.stringify({
    path: extracted.path, role: args.role, skeleton: skeletonHash, flags: [],
  })).slice(0, 32);
  emit(makeEvent(args, "state.observed", {
    url: extracted.url,
    path: extracted.path,
    title: extracted.title,
    skeleton_hash: skeletonHash,
    body_length: extracted.bodyLength,
    link_count: (extracted.links || []).length,
  }, {source: "browser_worker", worker: `ts-playwright:${args.role}`,
      url: extracted.url}, stateFingerprint));
  for (const form of extracted.forms || []) {
    const nonceFields = (form.fields || []).filter((f: any) => /nonce/i.test(f.name));
    const actionValue = (form.fields || []).find((f: any) => f.name === "action");
    emit(makeEvent(args, "action.discovered", {
      kind: "form_submit", action: form.action, method: form.method,
      form_id: form.id, ajax_action: actionValue ? actionValue.value : "",
      fields: (form.fields || []).map((f: any) => f.name).filter(Boolean),
      nonce_fields: nonceFields.map((f: any) => f.name),
      state_url: extracted.url,
    }, {source: "browser_worker", worker: `ts-playwright:${args.role}`,
        url: extracted.url}, stateFingerprint));
  }
  for (const nonce of extracted.nonces || []) {
    if (!nonce.value) continue;
    emit(makeEvent(args, "nonce.observed", {
      name: nonce.name, value: redactNonce(nonce.value), source_kind: nonce.source,
      page_url: extracted.url, role: args.role,
    }, {source: "browser_worker", worker: `ts-playwright:${args.role}`,
        url: extracted.url}, stateFingerprint));
  }
  return stateFingerprint;
}


function runSelfTest(): void {
  const assert = (cond: boolean, msg: string) => {
    if (!cond) throw new Error("self-test failed: " + msg);
  };
  assert(validRole("subscriber") && validRole("custom:manager"), "roles");
  assert(!validRole("root") && !validRole("custom:bad role"), "bad roles");
  assert(validateLocalBaseUrl("http://localhost:8089").hostname === "localhost", "sandbox ok");
  for (const bad of ["https://example.com", "http://user:pass@localhost:8089", "http://localhost:8089/?x=1"]) {
    let threw = false;
    try { validateLocalBaseUrl(bad); } catch { threw = true; }
    assert(threw, "reject " + bad);
  }
  assert(localPath("/wp-admin/profile.php") === "/wp-admin/profile.php", "local path");
  assert(localPath("/%252e%252e/admin") === null, "encoded traversal rejected");
  assert(localPath("//evil.test/x") === null, "protocol-relative rejected");
  assert(localPath("/a/../b") === null, "dotdot rejected");
  const ev = makeEvent(
    { baseUrl: "http://localhost:8089", role: "subscriber", plugin: "p",
      version: "1", out: "x.jsonl", path: "/", budgetMs: 60000,
   } as Args,
    "state.observed", { path: "/" }, { source: "browser_worker" });
  assert(ev.event_id === "" && ev.schema_version === "1.0.0", "ids assigned at finalization");
  assert(ev.fingerprint === undefined, "no fingerprint when unset");
  const ev2 = makeEvent(
    { baseUrl: "http://localhost:8089", role: "subscriber", plugin: "p",
      version: "1", out: "x.jsonl", path: "/", budgetMs: 60000 } as Args,
    "state.observed", { path: "/" }, { source: "browser_worker" });
  finalizeEventIDs([ev, ev2]);
  assert(ev.event_id.length === 24 && ev.event_id !== ev2.event_id,
    "duplicate observations get distinct occurrence ids after finalization");
  assert(ev.event_id === mintEventID(ev, 0), "occurrence 0 mint matches");
  console.log(JSON.stringify({ selfTest: "pass" }));
}

function runGolden(path: string): void {
  const fx = JSON.parse(fs.readFileSync(path, "utf8"));
  const events = fx.events as EventRecord[];
  finalizeEventIDs(events);
  const got = events.map((e) => e.event_id);
  if (JSON.stringify(got) !== JSON.stringify(fx.expected_ids)) {
    throw new Error("golden event ids mismatch: " + JSON.stringify(got));
  }
  process.stdout.write(JSON.stringify({ golden: "pass" }) + "\n");
}

async function main(): Promise<void> {
  if (process.argv.includes("--self-test")) { runSelfTest(); return; }
  const goldenIdx = process.argv.indexOf("--golden");
  if (goldenIdx >= 0) { runGolden(process.argv[goldenIdx + 1]); return; }
  const args = parseArgs();
  // Interactive canary mode was removed: it required a per-attempt reset
  // provider that does not exist; standalone interaction is not supported.
  const base = validateLocalBaseUrl(args.baseUrl);
  if (!validRole(args.role)) throw new Error("unsupported role identifier");
  if (!Number.isFinite(args.budgetMs) || args.budgetMs < 1000 ||
      args.budgetMs > 300000) throw new Error("crawl budget out of range");
  const startPath = localPath(args.path);
  if (!startPath) throw new Error("start path must be a local relative path");
  const started = Date.now();
  const events: EventRecord[] = [];
  const seed = seedFromFile(args.out);
  fs.writeFileSync(args.out, "", { encoding: "utf8", mode: 0o600 });
  try { fs.chmodSync(args.out, 0o600); } catch { /* Windows ACLs */ }
  const emit = (event: EventRecord): void => {
    if (events.length >= 2000) throw new Error("event count budget exceeded");
    events.push(event);
  };
  const flushEvents = (): void => {
    finalizeEventIDs(events, seed);
    fs.writeFileSync(args.out, events.map((e) => JSON.stringify(e)).join("\n") +
      (events.length ? "\n" : ""), { encoding: "utf8", mode: 0o600 });
    try { fs.chmodSync(args.out, 0o600); } catch { /* Windows ACLs */ }
  };

  const browser: Browser = await chromium.launch({ channel: "chrome", headless: true });
  const context: BrowserContext = await browser.newContext({
    viewport: { width: 1280, height: 900 },
  });
  await context.route("**/*", async (route) => {
    let target: URL;
    try { target = new URL(route.request().url()); }
    catch { await route.abort(); return; }
    if (target.origin !== base.origin) {
      emit(makeEvent(args, "egress.blocked", {
        target_host: target.hostname,
        target_path: target.pathname,
        resource_type: route.request().resourceType(),
      }, {source: "browser_worker", worker: `ts-playwright:${args.role}`}));
      await route.abort("blockedbyclient");
      return;
    }
    await route.continue();
  });
  const page: Page = await context.newPage();

  const requests: Array<Record<string, string>> = [];
  page.on("request", (req) => {
    if (requests.length < 100) {
      requests.push({
        method: req.method(),
        url: (() => {
          const parsed = new URL(req.url());
          return parsed.origin + parsed.pathname;
        })(),
        resource_type: req.resourceType(),
      });
    }
  });

  try {
    await login(page, args);
    const seedPaths = [startPath, "/"];
    if (args.role !== "anonymous") seedPaths.push("/wp-admin/profile.php");
    seedPaths.push(...readFrontier(args.frontierFile));
    const queue = [...new Set(seedPaths.map(localPath).filter(Boolean) as string[])];
    const queued = new Set(queue);
    const visited = new Set<string>();
    const pageObservations: Array<{path: string; extracted: any; fingerprint: string}> = [];
    while (queue.length && pageObservations.length < 20 &&
           Date.now() - started < args.budgetMs) {
      const currentPath = queue.shift()!;
      if (visited.has(currentPath)) continue;
      visited.add(currentPath);
      const remaining = args.budgetMs - (Date.now() - started);
      try {
        const target = new URL(currentPath, base.origin).href;
        await page.goto(target, {
          waitUntil: "domcontentloaded", timeout: Math.min(remaining, 10000),
        });
        const extracted = await extractPage(page);
        const fingerprint = emitPageObservations(args, extracted, emit);
        pageObservations.push({path: currentPath, extracted, fingerprint});
        for (const link of extracted.links || []) {
          const safeLink = localPath(String(link));
          if (safeLink && !queued.has(safeLink) && !visited.has(safeLink)) {
            queued.add(safeLink);
            queue.push(safeLink);
          }
        }
      } catch (err) {
        emit(makeEvent(args, "state.observed", {
          path: currentPath,
          failure: "page_navigation_failed",
          error_type: err instanceof Error ? err.name : "unknown",
        }, {source: "browser_worker", worker: `ts-playwright:${args.role}`}));
      }
    }
    if (!pageObservations.length) {
      throw new Error("no local page could be explored within the crawl budget");
    }
    const firstPage = pageObservations[0];
    await page.goto(new URL(firstPage.path, base.origin).href, {
      waitUntil: "domcontentloaded", timeout: Math.max(1000,
        Math.min(args.budgetMs - (Date.now() - started), 10000)),
    });
    const extracted: any = await extractPage(page);
    for (const req of requests) {
      emit(
        makeEvent(
          args,
          "endpoint.called",
          {
            method: req.method,
            url: req.url,
            resource_type: req.resource_type,
            initiator_role: args.role,
          },
          { source: "browser_worker", worker: `ts-playwright:${args.role}`, url: extracted.url }
        )
      );
    }

    emit(
      makeEvent(
        args,
        "exploration.completed",
        {
          role: args.role,
          states: 1,
          actions: extracted.forms.length,
          nonces: (extracted.nonces || []).length,
          endpoints: requests.length,
          duration_ms: Date.now() - started,
        },
        { source: "browser_worker", worker: `ts-playwright:${args.role}` }
      )
    );

    flushEvents();
    process.stdout.write(
      JSON.stringify({
        ok: true,
        role: args.role,
        events: events.length,
        actions: extracted.forms.length,
        nonces: (extracted.nonces || []).length,
        out: args.out,
      }) + "\n"
    );
  } finally {
    await context.close();
    await browser.close();
  }
}

// Exported for unit tests (ping --self-test); harmless in normal runs.
export const __test = {
  parseArgs, validRole, validateLocalBaseUrl, localPath, readFrontier,
  sha256, makeEvent, canonicalJSON, mintEventID, finalizeEventIDs,
  eventIdentityKey,
};

main().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err) + "\n");
  process.exit(1);
});
