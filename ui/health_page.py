"""Database-wide diagnostics, explicitly requested by the local operator."""
import sqlite3
from threading import Lock

from flask import render_template, request

from database import health


def register(app, db_path):
    scanning = Lock()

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
