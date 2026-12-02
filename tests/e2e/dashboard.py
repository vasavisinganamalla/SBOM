"""Exercise the running dashboard and worker against the seeded test data."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from playwright.sync_api import expect, sync_playwright


def main():
    base_url = os.getenv("SENTINEL_WEB_URL", "http://127.0.0.1:8080")
    with sync_playwright() as playwright, TemporaryDirectory() as directory:
        sample = Path(directory) / "checkout-api.zip"
        with ZipFile(sample, "w") as archive:
            archive.writestr("checkout-api/requirements.txt", "# Runtime packages\nurllib3==1.24.1\n")
        browser = playwright.chromium.launch(executable_path=os.getenv("SENTINEL_BROWSER_EXECUTABLE"))
        page = browser.new_page(accept_downloads=True)
        page.goto(base_url)
        page.get_by_role("button", name="New scan", exact=True).click()
        page.get_by_label("Project file").set_input_files(sample)
        expect(page.get_by_text("Selected: checkout-api.zip", exact=True)).to_be_visible()
        page.get_by_role("button", name="Scan project").click()
        expect(page.get_by_role("heading", name="urllib3")).to_be_visible(timeout=30_000)
        search = page.get_by_role("searchbox", name="Search dependencies or advisories")
        search.fill("no-matching-dependency")
        expect(page.get_by_text("No findings match the current filters.")).to_be_visible()
        page.get_by_role("button", name="Clear filters").click()
        expect(page.get_by_role("heading", name="urllib3")).to_be_visible()
        search.fill("urllib3")
        expect(page.get_by_role("link", name="NVD", exact=True)).to_be_visible()
        expect(page.get_by_text("checkout-api/requirements.txt:2", exact=True)).to_be_visible()
        page.get_by_label("Review note").fill("Reviewed in the browser workflow test")
        page.get_by_role("button", name="Save review").click()
        expect(page.get_by_text("Review saved.")).to_be_visible()
        page.get_by_role("button", name="Reports", exact=True).click()
        with page.expect_download() as download:
            page.get_by_role("link", name="Export reviewed labels").click()
        reviewed, = Path(download.value.path()).read_text().splitlines()
        assert json.loads(reviewed)["priority_label"] == 3
        with page.expect_download() as download:
            page.get_by_role("link", name="Export OpenVEX").click()
        vex = json.loads(Path(download.value.path()).read_text())
        assert vex["statements"][0]["status"] == "under_investigation"
        page.get_by_role("button", name="Dependencies", exact=True).click()
        expect(page.get_by_role("img", name="Dependency graph", exact=False)).to_be_visible()
        browser.close()
    print("Dashboard scan, evidence, review, exports, and dependency graph verified")


if __name__ == "__main__":
    main()
