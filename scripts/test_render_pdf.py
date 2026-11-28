import pathlib
from playwright.sync_api import sync_playwright

pdf_path = pathlib.Path("CyberRecon-S/review_pack/CR-BFD4B385.pdf").resolve()
html_content = f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:0;">
    <embed src="{pdf_path.as_uri()}" type="application/pdf" style="width:100vw;height:100vh;">
</body>
</html>"""

with open("test_embed.html", "w", encoding="utf-8") as f:
    f.write(html_content)

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    page = browser.new_page(viewport={"width": 1200, "height": 1600})
    page.goto(pathlib.Path("test_embed.html").resolve().as_uri())
    page.wait_for_timeout(3000)
    page.screenshot(path="test_embed.png")
    print("Saved test_embed.png, size:", pathlib.Path("test_embed.png").stat().st_size)
    browser.close()
