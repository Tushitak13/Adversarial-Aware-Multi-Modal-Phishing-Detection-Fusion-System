
from pathlib import Path
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError


def capture_screenshot(url, output_path, timeout_ms=15000):
    parsed_url = urlparse(url)

    if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
        raise ValueError("Only valid HTTP and HTTPS URLs are supported")

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)

        try:
            context = browser.new_context(
                viewport={"width": 1366, "height": 768},
                device_scale_factor=1,
                accept_downloads=False,
                service_workers="block"
            )

            page = context.new_page()

            try:
                page.goto(
                    url,
                    wait_until="domcontentloaded",
                    timeout=timeout_ms
                )

                page.screenshot(
                    path=str(output_path),
                    full_page=True,
                    animations="disabled"
                )

            except PlaywrightTimeoutError:
                raise TimeoutError(
                    f"Website did not load within {timeout_ms} ms"
                )

            finally:
                context.close()

        finally:
            browser.close()

    return {
        "url": url,
        "screenshot_path": str(output_path),
        "success": True
    }
