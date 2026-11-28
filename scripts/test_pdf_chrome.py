import pathlib
from playwright.sync_api import sync_playwright

pdf_path = pathlib.Path("CyberRecon-S/review_pack/CR-BFD4B385.pdf").resolve()
html_content = f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:0;">
    <iframe src="{pdf_path.as_uri()}" style="width:100vw;height:100vh;border:none;"></iframe>
</body>
</html>"""
pathlib.Path("test_iframe.html").write_text(html_content, encoding="utf-8")

with sync_playwright() as p:
    browser = p.chromium.launch(
        headless=True,
        args=[
            "--enable-features=PdfOopif",
            "--enable-pdf-plugin",
            "--allow-file-access-from-files",
        ],
    )
    page = browser.new_page(viewport={"width": 1200, "height": 1600})
    page.goto(pathlib.Path("test_iframe.html").resolve().as_uri())
    page.wait_for_timeout(3000)
    page.screenshot(path="test_iframe.png")
    print("Size:", pathlib.Path("test_iframe.png").stat().st_size)
    browser.close()
