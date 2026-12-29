#!/usr/bin/env python3
"""Role-based WordPress exposure collector. Requires Playwright and provisioned test users.
Outputs one JSON object per discovered form/AJAX/REST nonce observation; nonce values are never emitted.
"""
import asyncio
import json
import os
import re
import sys
from collections import deque
from urllib.parse import urljoin, urlparse

from playwright.async_api import async_playwright

ROLES = ["unauth", "subscriber", "contributor", "author", "editor"]
NONCE_RE = re.compile(r"(?:_wpnonce|wp_rest|nonce|security)[\"'\s:=]+([A-Za-z0-9_-]{8,})", re.I)

async def main():
    base = os.environ.get("WP_AUDIT_URL", "").rstrip("/")
    if not base:
        raise SystemExit("Set WP_AUDIT_URL to the test WordPress base URL")
    max_pages = int(os.environ.get("WP_AUDIT_MAX_PAGES", "100"))
    host = urlparse(base).netloc
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        for role in ROLES:
            context = await browser.new_context()
            page = await context.new_page()
            if role != "unauth":
                user = os.environ.get(f"WP_AUDIT_{role.upper()}_USER")
                password = os.environ.get(f"WP_AUDIT_{role.upper()}_PASS")
                if not user or not password:
                    print(f"Skip {role}: credentials not configured", file=sys.stderr)
                    await context.close()
                    continue
                await page.goto(urljoin(base + "/", "wp-login.php"), wait_until="domcontentloaded")
                await page.locator("#user_login").fill(user)
                await page.locator("#user_pass").fill(password)
                await page.locator("#wp-submit").click()
                await page.wait_for_load_state("domcontentloaded")
                if "wp-login.php" in page.url:
                    print(f"Login failed for {role}", file=sys.stderr)
                    await context.close()
                    continue
            queue = deque([base + "/"])
            seen = set()
            while queue and len(seen) < max_pages:
                url = queue.popleft()
                if url in seen or urlparse(url).netloc != host:
                    continue
                seen.add(url)
                try:
                    await page.goto(url, wait_until="domcontentloaded", timeout=20000)
                    await page.wait_for_timeout(100)
                except Exception:
                    continue
                extracted = await page.evaluate("""() => {
                  const out=[];
                  const text=document.documentElement.outerHTML;
                  const hasNonce=(s)=>/(?:_wpnonce|wp_rest|nonce|security)[\\"'\\s:=]+[A-Za-z0-9_-]{8,}/i.test(s);
                  for(const f of document.forms){
                    const fields=[...f.querySelectorAll('input,button,select,textarea')];
                    const action=fields.find(x=>x.name==='action')?.value || new URL(f.action||location.href).searchParams.get('action') || '';
                    const nonce=fields.some(x=>/nonce|security/i.test(x.name||'')) || hasNonce(f.innerHTML);
                    out.push({kind:'form',action,route:'',nonce,source:'rendered form'});
                  }
                  for(const el of document.querySelectorAll('input[type=hidden],script')){
                    const s=(el.outerHTML||'')+' '+(el.textContent||'');
                    const m=s.match(/(?:action)[\\"'\\s:=]+([A-Za-z0-9_:-]+)/i);
                    if(/admin-ajax\\.php/i.test(s) || /wp_localize_script|wp.apiFetch|wpApiSettings|rest_url/i.test(s))
                      out.push({kind:/rest/i.test(s)?'rest-or-localized':'ajax-or-localized',action:m?m[1]:'',route:'',nonce:hasNonce(s),source:el.tagName.toLowerCase()});
                    const n=(el.name||''); if(/nonce|security/i.test(n)) out.push({kind:'hidden-field',action:'',route:'',nonce:true,source:n});
                  }
                  for(const a of document.querySelectorAll('a[href]')) out.push({kind:'link',href:a.href});
                  return {items:out,html:text};
                }""")
                for item in extracted["items"]:
                    if item.get("kind") == "link":
                        href=item.get("href","")
                        if urlparse(href).netloc == host and urlparse(href).scheme in ("http","https"):
                            clean=href.split("#",1)[0]
                            if clean not in seen: queue.append(clean)
                        continue
                    row={"plugin":"","role":role,"url":page.url,"kind":item["kind"],"action":item.get("action",""),"route":item.get("route",""),"nonce":"present" if item.get("nonce") else "","source":item.get("source","")}
                    print(json.dumps(row,separators=(",",":")))
                # Capture route/action strings and nonce presence in rendered script data.
                for match in NONCE_RE.finditer(extracted["html"]):
                    print(json.dumps({"plugin":"","role":role,"url":page.url,"kind":"rendered-nonce","action":"","route":"","nonce":"present","source":"page HTML"},separators=(",",":")))
                    break
            await context.close()
        await browser.close()

if __name__ == "__main__":
    asyncio.run(main())
