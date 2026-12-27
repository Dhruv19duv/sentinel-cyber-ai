"""Browser smoke test for the public, fixture-only demonstration."""

from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import sync_playwright


def check(browser, size):
    page = browser.new_page(viewport={"width": size[0], "height": size[1]})
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(URL)
    page.set_default_timeout(5000)
    assert page.locator(".row").count() == 4
    assert page.locator("body").evaluate("body => body.scrollWidth <= innerWidth")
    page.screenshot(path=f"preview-{size[0]}.png", full_page=True)
    page.get_by_text("View input").click()
    assert page.locator("dialog").is_visible()
    page.get_by_text("Close", exact=True).click()
    page.locator("#filters").get_by_text("High", exact=True).click()
    assert page.locator(".row").count() == 2
    page.locator(".row").last.click()
    assert page.locator("#title").inner_text() == "Audit logs expire early"
    page.locator("#filters").get_by_text("Medium", exact=True).click()
    assert page.locator(".row").count() == 1
    assert "Inventory" in page.locator("#path").inner_text()
    with page.expect_download() as download:
        page.locator("#export").click()
    assert download.value.path().read_bytes() == Path("examples/review.md").read_bytes()
    assert not errors, errors
    page.close()


if __name__ == "__main__":
    handler = partial(SimpleHTTPRequestHandler, directory="public")
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as httpd:
        URL = f"http://127.0.0.1:{httpd.server_port}/"
        Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as runner:
                browser = runner.chromium.launch()
                for viewport in [(1440, 960), (390, 844), (768, 1024)]:
                    check(browser, viewport)
                browser.close()
        finally:
            httpd.shutdown()
