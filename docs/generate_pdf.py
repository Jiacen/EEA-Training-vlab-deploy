#!/usr/bin/env python3
"""Render docs/manual.html (ZH) and docs/manual.en.html (EN) into formal A4 PDFs via Playwright."""

from __future__ import annotations

from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
CHROME_EXE = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

TARGETS = [
    (ROOT / "docs" / "manual.html", ROOT / "Eigen远程实验室验证码系统_完整部署与运维手册.pdf"),
    (ROOT / "docs" / "manual.en.html", ROOT / "Eigen_Training_Environment_Deployment_and_Operations_Guide_v3.4_EN.pdf"),
]


def main() -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME_EXE, headless=True)
        for html_path, pdf_path in TARGETS:
            if not html_path.exists():
                continue
            page = browser.new_page()
            page.goto(html_path.as_uri(), wait_until="networkidle")
            page.pdf(
                path=str(pdf_path),
                prefer_css_page_size=True,
                print_background=True,
                display_header_footer=False,
            )
            page.close()
            print(f"[OK] Generated PDF: {pdf_path} ({pdf_path.stat().st_size / 1024:.1f} KB)")
        browser.close()


if __name__ == "__main__":
    main()
