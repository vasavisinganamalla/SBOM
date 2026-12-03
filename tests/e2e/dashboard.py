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
        page.get_by_label("Project upload").set_input_files(sample)
        expect(page.get_by_text("Selected: checkout-api.zip", exact=True)).to_be_visible()
        page.get_by_role("button", name="Scan project").click()
        expect(page.get_by_role("heading", name="urllib3")).to_be_visible(timeout=30_000)
        for method in ("Weighted baseline", "CVSS", "Maintenance rank sum", "XGBoost"):
            expect(page.get_by_role("columnheader", name=method, exact=True)).to_be_visible()
        expect(page.get_by_role("cell", name="9.80", exact=True)).to_be_visible()
        search = page.get_by_role("searchbox", name="Search dependencies or advisories")
        search.fill("no-matching-dependency")
        expect(page.get_by_text("No findings match the current filters.")).to_be_visible()
        page.get_by_role("button", name="Clear filters").click()
        expect(page.get_by_role("heading", name="urllib3")).to_be_visible()
        search.fill("urllib3")
        expect(page.get_by_role("link", name="NVD", exact=True)).to_be_visible()
        expect(page.get_by_text("checkout-api/requirements.txt:2", exact=True)).to_be_visible()
        page.get_by_role("button", name="Open priority 1", exact=True).click()
        for choice in ("0 · Monitor", "1 · Normal", "3 · Immediate", "2 · High"):
            option = page.get_by_role("radio", name=choice, exact=True)
            option.check()
            expect(option).to_be_checked()
        page.get_by_label("Review note").fill("Reviewed in the browser workflow test")
        page.get_by_role("button", name="Save review").click()
        expect(page.get_by_text("Review saved.")).to_be_visible()
        page.get_by_role("button", name="Reports", exact=True).click()
        with page.expect_download() as download:
            page.get_by_role("link", name="Export reviewed labels").click()
        reviewed, = Path(download.value.path()).read_text().splitlines()
        assert json.loads(reviewed)["priority_label"] == 2
        with page.expect_download() as download:
            page.get_by_role("link", name="Export OpenVEX").click()
        vex = json.loads(Path(download.value.path()).read_text())
        assert vex["statements"][0]["status"] == "under_investigation"
        page.get_by_role("button", name="Dependencies", exact=True).click()
        expect(page.get_by_role("img", name="Dependency graph", exact=False)).to_be_visible()
        expect(page.locator(".graph canvas").first).to_be_visible()
        graph_search = page.get_by_label("Find a package in the graph")
        graph_search.fill("impossible-package-name")
        expect(page.get_by_text("No matching packages.")).to_be_visible()
        graph_search.fill("urllib3")
        expect(page.locator(".graph canvas").first).to_be_visible()
        page.get_by_role("button", name="New scan", exact=True).click()
        page.locator(".upload-drop").evaluate("""zone => {
          const leaf = {isFile: true, fullPath: '/parking/app.py',
            file: done => done(new File(['eval(request_data)'], 'app.py'))};
          const root = {isDirectory: true, name: 'parking', createReader() {
            let done = false;
            return {readEntries(resolve) { resolve(done ? [] : [leaf]); done = true; }};
          }};
          const event = new Event('drop', {bubbles: true, cancelable: true});
          Object.defineProperty(event, 'dataTransfer', {
            value: {items: [{webkitGetAsEntry: () => root}], files: []}
          });
          zone.dispatchEvent(event);
        }""")
        expect(page.get_by_text("Selected: 1 supported files")).to_be_visible()
        page.get_by_role("button", name="Scan project").click()
        expect(page.get_by_text("parking/app.py:1:1", exact=True)).to_be_visible(timeout=30_000)
        page.get_by_role("navigation", name="Workspace").get_by_role("button", name="Projects").click()
        delete = page.get_by_role("button", name="Delete project parking")
        expect(delete).to_have_count(0)
        row = page.get_by_role("button", name="parking", exact=True)
        box = row.bounding_box()
        assert box
        x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
        page.mouse.move(x, y)
        page.mouse.down()
        page.mouse.move(x - 90, y, steps=6)
        page.mouse.up()
        expect(delete).to_be_visible()
        page.once("dialog", lambda dialog: dialog.dismiss())
        delete.click()
        expect(delete).to_be_visible()
        page.once("dialog", lambda dialog: dialog.accept())
        delete.click()
        expect(delete).to_have_count(0)
        actions = page.get_by_role("button", name="Actions for checkout-api")
        actions.click()
        expect(page.get_by_role("button", name="Delete project checkout-api")).to_be_visible()
        actions.click()
        page.get_by_role("button", name="checkout-api", exact=True).press("ArrowLeft")
        other = page.get_by_role("button", name="Delete project checkout-api")
        expect(other).to_be_focused()
        other.press("Escape")
        expect(other).to_have_count(0)
        browser.close()
    print("Dashboard scan, evidence, review, exports, dependency graph, and project deletion verified")


if __name__ == "__main__":
    main()
