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
  interact: boolean;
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
    // Credentials: env (ECHOSPIDER_*) preferred — daemon sets them;
    // argv kept only for manual CLI use (visible in process lists).
    username: process.env.ECHOSPIDER_USERNAME || map["username"],
    password: process.env.ECHOSPIDER_PASSWORD || map["password"],
    out: map["out"] || "events.jsonl",
    path: map["path"] || "/",
    budgetMs: Number(map["budget-ms"] || "60000"),
    interact: map["interact"] === "1" || map["interact"] === "true",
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

function sha256(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function makeEvent(
  args: Args,
  eventType: string,
  data: Record<string, unknown>,
  provenance: Record<string, unknown>,
  fingerprint?: string
): EventRecord {
  const stable = JSON.stringify({
    plugin: args.plugin,
    version: args.version,
    role: args.role,
    eventType,
    data,
    fingerprint: fingerprint || "",
  });
  return {
    schema_version: "1.0.0",
    event_id: sha256(stable).slice(0, 24),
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
  await page.goto(`${args.baseUrl}/wp-login.php`, { waitUntil: "domcontentloaded", timeout: 60000 });
  await page.fill("#user_login", args.username);
  await page.fill("#user_pass", args.password || "");
  await page.click("#wp-submit");
  await page.waitForLoadState("domcontentloaded", { timeout: 60000 });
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
      name: nonce.name, value: nonce.value, source_kind: nonce.source,
      page_url: extracted.url, role: args.role,
    }, {source: "browser_worker", worker: `ts-playwright:${args.role}`,
        url: extracted.url}, stateFingerprint));
  }
  return stateFingerprint;
}

async function main(): Promise<void> {
  const args = parseArgs();
  if (args.interact) {
    throw new Error(
      "interactive canaries require a per-attempt reset provider; standalone mode is disabled");
  }
  const base = validateLocalBaseUrl(args.baseUrl);
  if (!validRole(args.role)) throw new Error("unsupported role identifier");
  if (!Number.isFinite(args.budgetMs) || args.budgetMs < 1000 ||
      args.budgetMs > 300000) throw new Error("crawl budget out of range");
  const startPath = localPath(args.path);
  if (!startPath) throw new Error("start path must be a local relative path");
  const started = Date.now();
  const events: EventRecord[] = [];
  fs.writeFileSync(args.out, "", "utf8");
  const emit = (event: EventRecord): void => {
    if (events.length >= 2000) throw new Error("event count budget exceeded");
    events.push(event);
    fs.appendFileSync(args.out, JSON.stringify(event) + "\n", "utf8");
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
          waitUntil: "domcontentloaded", timeout: Math.min(remaining, 60000),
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
      waitUntil: "domcontentloaded", timeout: 60000,
    });
    const extracted: any = await extractPage(page);
    const stateFingerprint = firstPage.fingerprint;

    if (args.interact) {
      const formCount = (extracted.forms || []).length;
      for (let fi = 0; fi < formCount; fi++) {
        const form = extracted.forms[fi];
        const fields = form.fields || [];
        const actionValue = fields.find((f: any) => f.name === "action");
        if (!actionValue) continue;
        const formText = JSON.stringify(form).toLowerCase();
        if (/delete|remove|reset|drop|truncate|destroy|uninstall/.test(formText)) {
          emit(makeEvent(args, "state.observed", {
            destructive_skipped: true,
            form_id: form.id,
            ajax_action: actionValue.value,
          }, { source: "browser_worker", worker: `ts-playwright:${args.role}` }, stateFingerprint));
          continue;
        }
        const canary = "ES_CANARY_" + crypto.randomBytes(3).toString("hex");
        let interaction: any = { ok: false, status: 0, text: "" };
        try {
          interaction = await page.evaluate(
            async ({ formIndex, canaryValue }) => {
              const f = document.forms[formIndex] as HTMLFormElement;
              if (!f) return { ok: false, status: 0, text: "" };
              const textInputs = Array.from(
                f.querySelectorAll("input[type=text], input:not([type]), textarea")
              ) as Array<HTMLInputElement | HTMLTextAreaElement>;
              for (const inp of textInputs) {
                inp.value = canaryValue;
              }
              const fd = new FormData(f);
              const resp = await fetch(f.action || window.location.href, {
                method: (f.method || "post").toUpperCase(),
                body: fd,
                credentials: "same-origin",
              });
              let text = "";
              if (resp.body) {
                const reader = resp.body.getReader();
                const decoder = new TextDecoder();
                let bytes = 0;
                while (true) {
                  const chunk = await reader.read();
                  if (chunk.done) break;
                  bytes += chunk.value.byteLength;
                  if (bytes > 65536) {
                    await reader.cancel();
                    break;
                  }
                  text += decoder.decode(chunk.value, {stream: true});
                }
                text = (text + decoder.decode()).slice(0, 800);
              }
              return { ok: true, status: resp.status, text };
            },
            { formIndex: fi, canaryValue: canary }
          );
        } catch (err) {
          interaction = { ok: false, status: 0, text: String(err) };
        }
        emit(
          makeEvent(
            args,
            "endpoint.called",
            {
              interaction: true,
              form_id: form.id,
              ajax_action: actionValue.value,
              action: form.action,
              status: interaction.status,
              canary,
              response_excerpt: interaction.text || "",
            },
            { source: "browser_worker", worker: `ts-playwright:${args.role}`, url: extracted.url },
            stateFingerprint
          )
        );
        if (interaction.text && String(interaction.text).includes(canary)) {
          emit(
            makeEvent(
              args,
              "canary.reflected",
              { form_id: form.id, ajax_action: actionValue.value, canary },
              { source: "browser_worker", worker: `ts-playwright:${args.role}`, url: extracted.url },
              stateFingerprint
            )
          );
        }
      }
    }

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

    fs.writeFileSync(args.out, events.map((e) => JSON.stringify(e)).join("\n") + "\n", "utf8");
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

main().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err) + "\n");
  process.exit(1);
});
