
from pathlib import Path
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError


def capture_screenshot(url, output_path, timeout_ms=45000):
    parsed_url = urlparse(url)

    if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
        raise ValueError("Only valid HTTP and HTTPS URLs are supported")

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)

        try:
            context = browser.new_context(
                viewport={"width": 1366, "height": 900},
                device_scale_factor=1,
                accept_downloads=False,
                service_workers="block"
            )

            page = context.new_page()

            try:
                response = page.goto(
                    url,
                    wait_until="domcontentloaded",
                    timeout=timeout_ms
                )

                page.wait_for_timeout(5000)

                try:
                    page.wait_for_load_state(
                        "networkidle",
                        timeout=10000
                    )
                except PlaywrightTimeoutError:
                    pass

                page.evaluate("""
                    async () => {
                        const images = Array.from(document.images);
                        await Promise.all(
                            images.map(img => {
                                if (img.complete) return Promise.resolve();
                                return new Promise(resolve => {
                                    img.addEventListener('load', resolve, {once: true});
                                    img.addEventListener('error', resolve, {once: true});
                                    setTimeout(resolve, 5000);
                                });
                            })
                        );
                    }
                """)

                page.screenshot(
                    path=str(output_path),
                    full_page=True,
                    animations="disabled",
                    timeout=timeout_ms
                )

                return {
                    "url": url,
                    "status_code": response.status if response else None,
                    "page_title": page.title(),
                    "screenshot_path": str(output_path),
                    "page_height": page.locator("body").evaluate(
                        "(element) => element.scrollHeight"
                    ),
                    "success": True
                }

            finally:
                context.close()

        finally:
            browser.close()
