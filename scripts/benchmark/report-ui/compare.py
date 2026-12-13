"""Compare the two local mock report UIs, or summarize a saved run."""

import argparse
import hashlib
import json
import os
import statistics
import time
from pathlib import Path

APPS = [("APEX", 3131), ("ARTEX", 3132)]
BASELINE = Path(__file__).with_name("baseline.json")
METRICS = ("list_ms", "detail_ms", "report_ms", "copy_ms", "total_ms")


def clock():
    return time.perf_counter() * 1000


def measure(page, app, port, iteration):
    start = clock()
    page.goto(f"http://127.0.0.1:{port}/function/tasks",
              wait_until="domcontentloaded", timeout=120000)
    link = page.locator('a[href*="t-vpn-edge"]').filter(has_text="Perimeter recon").first
    link.wait_for()
    loaded = clock()
    link.click()
    tab = page.get_by_role("tab", name="Report", exact=True)
    tab.wait_for(timeout=120000)
    detail = clock()
    tab.click()
    copy = page.get_by_role("button", name="Copy", exact=True).first
    copy.wait_for()
    shown = clock()
    page.evaluate('navigator.clipboard.writeText("")')
    copy.click()
    page.get_by_text("Markdown copied", exact=True).first.wait_for()
    text = page.evaluate("navigator.clipboard.readText()")
    end = clock()
    return dict(app=app, iteration=iteration, list_ms=round(loaded-start),
                detail_ms=round(detail-loaded), report_ms=round(shown-detail),
                copy_ms=round(end-shown), total_ms=round(end-start),
                sha256=hashlib.sha256(text.encode()).hexdigest())


def run():
    from playwright.sync_api import sync_playwright

    origins = tuple(f"http://127.0.0.1:{port}/" for _, port in APPS)
    rows = []
    with sync_playwright() as driver:
        browser = driver.chromium.launch(
            executable_path=os.getenv("PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH"))
        print("Chromium", browser.version)
        context = browser.new_context(permissions=["clipboard-read", "clipboard-write"],
                                      viewport={"width": 1600, "height": 960})
        page = context.new_page()
        page.set_default_timeout(30000)
        page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(origins)
                   else r.abort())
        for i in range(11):
            for app, port in APPS[::(-1)**i]:
                row = measure(page, app, port, i)
                print(app, i, row["total_ms"], "ms", flush=True)
                rows.append(row)
        browser.close()
    return rows


def summarize(rows):
    reference = json.loads(BASELINE.read_text())
    if len(rows) != 22:
        raise ValueError("Expected one warm-up and ten measured pairs")
    for app, _ in APPS:
        samples = [r for r in rows if r["app"] == app]
        if [r["iteration"] for r in samples] != list(range(11)):
            raise ValueError(f"{app} missing or duplicate iterations")
        expected = {r["sha256"] for r in reference if r["app"] == app}
        if len(expected) != 1 or any(r["sha256"] not in expected for r in samples):
            raise ValueError(f"{app} clipboard differs from the reference mock report")
        print(app, "10/10 | min / median / max")
        for key in METRICS:
            values = [r[key] for r in samples[1:]]
            print(key, min(values), statistics.median(values), max(values))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", type=Path, help="Read a saved JSON file offline")
    parser.add_argument("--output", type=Path, default=Path("report-ui-results.json"))
    args = parser.parse_args()
    if args.summary:
        summarize(json.loads(args.summary.read_text()))
    else:
        if args.output.resolve() == BASELINE.resolve():
            parser.error("Choose an output other than the reference baseline")
        results = run()
        args.output.write_text(json.dumps(results, indent=2) + "\n")
        summarize(results)
