"""Local Flask worker. One large correlation at a time bounds peak memory."""
import logging
from core.tasks import execute
import secrets
import threading
import time
from contextlib import closing

from core.correlation import run_correlation
from core.timeline import count_events
from database import db


class Cancelled(Exception):
    pass


class CorrelationJobs:
    def __init__(self, path, limit):
        self.path = path
        self.limit = limit
        self.lock = threading.Lock()
        self.jobs = {}
        with closing(db.connect(path)) as c:
            c.execute("""CREATE TABLE IF NOT EXISTS job_history(
              token TEXT PRIMARY KEY, investigation_id INTEGER NOT NULL, task TEXT NOT NULL,
              created TEXT DEFAULT CURRENT_TIMESTAMP, state TEXT NOT NULL, detail TEXT, elapsed REAL)""")
            c.execute("UPDATE job_history SET state='interrupted',detail='Review results before restarting' "
                      "WHERE state='running'")
            c.commit()

    def active(self, inv):
        with self.lock:
            return next((token for token, job in self.jobs.items()
                         if job["inv"] == inv and job["task"] == "correlation" and job["state"] == "running"), None)

    def start(self, inv, options, task="correlation"):
        with self.lock:
            for token, job in self.jobs.items():
                if job["state"] == "running":
                    if job["inv"] == inv and job["options"] == options and task == job["task"]:
                        return token
                    raise ValueError("A job is already running. Wait for it to finish before starting another.")
            while len(self.jobs) >= 32:
                self.jobs.pop(next(iter(self.jobs)))
            token = secrets.token_urlsafe(20)
            job = dict(token=token, task=task, inv=inv, options=options, state="running", stage="Counting events", percent=0,
                       started=time.monotonic(), cancel=False, total=None)
            with closing(db.connect(self.path)) as c:
                c.execute("INSERT INTO job_history(token,investigation_id,task,state) VALUES(?,?,?,'running')",
                          (token, inv, task))
                c.commit()
            self.jobs[token] = job
            threading.Thread(target=self._work, args=(job,), daemon=True).start()
            return token

    def status(self, token, inv, cancel=False):
        with self.lock:
            job = self.jobs.get(token)
            if not job or job["inv"] != inv:
                return None
            if cancel and job["state"] == "running" and job["percent"] < 99:
                job["cancel"] = True
            return dict(job, elapsed=round(job.get("finished", time.monotonic()) - job["started"], 1))

    def _work(self, job):
        def progress(stage, percent):
            with self.lock:
                if job["cancel"]:
                    raise Cancelled()
                job.update(stage=stage, percent=int(percent))

        def finish(state, stage, **values):
            with self.lock:
                job.update(state=state, stage=stage, finished=time.monotonic(), **values)

            try:
                with closing(db.connect(self.path)) as c:
                    c.execute("UPDATE job_history SET state=?,detail=?,elapsed=? WHERE token=?",
                              (state, stage, round(job["finished"]-job["started"], 2), job["token"]))
                    c.commit()
            except Exception:
                logging.exception("Could not record job completion")

        try:
            opts = job["options"]
            with closing(db.connect(self.path)) as conn:
                if job["task"] != "correlation":
                    conn.set_progress_handler(lambda: int(job["cancel"]), 5000)
                    result = execute(conn, job["inv"], job["task"], opts, progress)
                    if job["task"] in {"questions", "missing", "visibility", "pdf"}:
                        progress("Finishing", 99)
                    if isinstance(result, bytes):
                        finish("done", "PDF ready", pdf=result, percent=100)
                    else:
                        finish("done", result, percent=100)
                    return
                size = count_events(conn, job["inv"], sources=opts["sources"], start=opts["start"], end=opts["end"])
                with self.lock:
                    job["total"] = size
                progress("Checking scope", 1)
                if size > self.limit and not (opts["start"] and opts["end"]):
                    raise ValueError(f"{size:,} events in scope. Set a start and end time first.")
                result = run_correlation(conn, job["inv"], **opts, total=size, progress=progress, reuse=True)
            finish("done", "Completed", result=result, percent=100)
        except Cancelled:
            finish("cancelled", "Cancelled. No new run was saved.")
        except ValueError as exc:
            if job["cancel"]:
                finish("cancelled", "Cancelled. Review any completed steps.")
            else:
                finish("failed", str(exc))
        except Exception:
            if job["cancel"]:
                finish("cancelled", "Cancelled. Review any completed steps.")
                return
            logging.exception("Task failed")
            finish("failed", "Task failed. Check the server log and try again.")
