"""Optional local integration check with Playwright and installed Edge. Synthetic records only."""
import os
import tempfile
import threading
from contextlib import closing
from pathlib import Path

from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

from core import perf
from database import db
from core.correlation import run_correlation
from tools.make_demo_db import EVENTS


def main():
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)/"browser.db"
        os.environ["NETCAUSE_DB"] = str(path)
        perf._background = lambda *a, **kw: None
        from app import app
        with closing(db.connect(path)) as c:
            inv = db.get_or_create_investigation(c, "Synthetic")
            file_id = db.register_file(c, inv, "demo", "synthetic", 0, "demo")
            db.insert_events(c, inv, file_id, EVENTS)
            c.commit()
            run_correlation(c, inv)
        with make_server("127.0.0.1", 0, app, threaded=True) as server, sync_playwright() as pw:
            origin = f"http://127.0.0.1:{server.server_port}"
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            browser = pw.chromium.launch(channel="msedge", headless=True)
            try:
                page = browser.new_page(viewport={"width":1280, "height":800})
                page.set_default_timeout(6000)
                errors = []
                page.on("pageerror", lambda e: errors.append(str(e)))
                for route in ("", "case","jobs","workspace","reconstruct","sessions","research","incidents","report",
                              "events","timeline","sufficiency","missing","settings","health"):
                    response = page.goto(origin+"/"+route)
                    assert response.ok and page.locator("main h1").first.is_visible(), route
                    print(route or "dashboard", page.locator("main h1").first.inner_text())
                page.get_by_role("button",name="Run database check").click()
                page.get_by_text("Active checks passed").wait_for()
                page.goto(origin+"/integrity")
                mode = page.locator('select[name="cadence_check"]')
                irregular = page.locator('select[name="irregular_check"]')
                gaps = page.locator('select[name="gap_check"]')
                sparse = page.locator('select[name="sparse_check"]')
                elapsed = page.locator('select[name="elapsed_check"]')
                spacing = page.locator('select[name="spacing_check"]')
                bridge = page.locator('select[name="bridge_check"]')
                assert bridge.input_value() == spacing.input_value() == elapsed.input_value() == mode.input_value() == irregular.input_value() == gaps.input_value() == sparse.input_value() == "1"
                for value, message in (("0", "Only larger reversals"), ("1", "expected schedule")):
                    mode.select_option(value)
                    irregular.select_option(value)
                    gaps.select_option(value)
                    sparse.select_option(value)
                    elapsed.select_option(value)
                    spacing.select_option(value)
                    bridge.select_option(value)
                    page.locator('form[action*="integrity/run"] button').click()
                    page.get_by_text(message).first.wait_for()
                    status = "checks were disabled" if value == "0" else "use partial recovery"
                    page.get_by_text(status).first.wait_for()
                    gap_status = "enabled" if value == "1" else "disabled"
                    page.get_by_text("Long gap checks were " + gap_status).first.wait_for()
                    page.get_by_text("Local checks across gaps " + gap_status).first.wait_for()
                    if value == "1":
                        page.get_by_text("Elapsed time checks enabled").first.wait_for()
                    page.get_by_text("Sparse checks " + gap_status).first.wait_for()
                page.goto(origin+"/graph?view=lanes")
                circles = page.locator("#chart circle")
                circles.first.wait_for()
                count = circles.count()
                page.locator("#group").click()
                assert 0 < circles.count() <= count
                circles.first.click()
                assert circles.count() == count
                page.locator("[data-event]").last.click()
                assert page.locator("#inspection h3").is_visible()
                page.get_by_role("link",name="Workspace",exact=True).click()
                page.get_by_placeholder("Investigator comment").fill("Synthetic note")
                page.get_by_role("button",name="Save entry").click()
                page.get_by_text("Synthetic note",exact=True).wait_for()
                page.get_by_role("link",name="Report",exact=True).click()
                page.locator("#profile").select_option(label="Closure")
                assert page.locator('input[name="sec"][value="case"]').is_checked()
                with page.expect_download() as downloaded:
                    page.get_by_role("button",name="Download DOCX").click()
                assert downloaded.value.suggested_filename.endswith(".docx")
                assert not errors, errors
                print("UI checks passed")
            finally:
                browser.close()
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    main()
