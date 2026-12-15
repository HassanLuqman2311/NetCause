"""Database-wide diagnostics, explicitly requested by the local operator."""
import sqlite3
from threading import Lock

from flask import render_template, request

from database import health
from core import config


def register(app, db_path):
    scanning = Lock()

    @app.get("/settings")
    def settings():
        from flask import g
        import sqlite3
        search = g.conn.execute("SELECT 1 FROM sqlite_master WHERE name='event_search'").fetchone()
        return render_template("settings.html", settings=config, sqlite=sqlite3.sqlite_version,
                               indexed=bool(search))

    @app.route("/health", methods=["GET", "POST"])
    def database_health():
        if request.method != "POST":
            return render_template("health.html")
        if not scanning.acquire(blocking=False):
            return render_template("health.html", error="A check is running. Try again shortly."), 409
        try:
            report = health.check(db_path)
        except (sqlite3.Error, OSError):
            app.logger.exception("Database check failed")
            return render_template("health.html", error="Check failed. Review the server log."), 503
        finally:
            scanning.release()
        return render_template("health.html", report=report)
