#!/usr/bin/env python3
"""Render docs/manual.html into a formal A4 PDF using system Chrome via Playwright."""

from __future__ import annotations

from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
HTML_PATH = ROOT / "docs" / "manual.html"
PDF_PATH = ROOT / "Eigen远程实验室验证码系统_完整部署与运维手册.pdf"
CHROME_EXE = r"C:\Program Files\Google\Chrome\Application\chrome.exe"


def main() -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME_EXE, headless=True)
        page = browser.new_page()
        page.goto(HTML_PATH.as_uri(), wait_until="networkidle")
        page.pdf(
            path=str(PDF_PATH),
            prefer_css_page_size=True,
            print_background=True,
            display_header_footer=False,
        )
        browser.close()
    print(f"[OK] Generated PDF: {PDF_PATH} ({PDF_PATH.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    main()
