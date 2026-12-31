"""Visit the live PromptShield app like a real browser, and wake it if it went to sleep.

Streamlit Community Cloud puts apps to sleep after 12 hours without visitors. A plain HTTP
request does not count as a visit (the app only starts when a browser opens its WebSocket),
so this script uses a headless Chromium browser. Run by .github/workflows/keep-awake.yml.
"""
import asyncio
import re
import sys

from playwright.async_api import async_playwright

URL = "https://promptshield-sravya.streamlit.app/"


async def main() -> int:
    async with async_playwright() as p:
        browser = await p.chromium.launch()
        page = await browser.new_page()
        await page.goto(URL, wait_until="domcontentloaded", timeout=120_000)
        await page.wait_for_timeout(10_000)
        wake = page.get_by_role("button", name=re.compile(r"get this app back up", re.I))
        if await wake.count():
            print("App was asleep: clicking the wake-up button")
            await wake.first.click()
            await page.wait_for_timeout(90_000)   # give it time to boot
        else:
            print("App is awake: visit registered")
            await page.wait_for_timeout(20_000)   # stay long enough to count as a session
        await browser.close()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
