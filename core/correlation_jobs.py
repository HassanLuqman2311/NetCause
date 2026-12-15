"""Local Flask worker. One large correlation at a time bounds peak memory."""
import logging
import json
from pathlib import Path
from core.config import PROJECT_ROOT, VERSION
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
    def __init__(self, path, limit, recover=True):
        self.path = path
        self.limit = limit
        self.lock = threading.Lock()
        self.jobs = {}
        with closing(db.connect(path)) as c:
            c.execute("""CREATE TABLE IF NOT EXISTS job_history(
              token TEXT PRIMARY KEY, investigation_id INTEGER NOT NULL, task TEXT NOT NULL,
              created TEXT DEFAULT CURRENT_TIMESTAMP, state TEXT NOT NULL, detail TEXT, elapsed REAL)""")
            c.execute("""CREATE TABLE IF NOT EXISTS pending_jobs(
                token TEXT PRIMARY KEY REFERENCES job_history(token) ON DELETE CASCADE,
                payload TEXT NOT NULL, retries INTEGER DEFAULT 0)""")
            c.commit()
        if recover:
            self.recover()

    @staticmethod
    def _scope(c, inv):
        # Imported files are immutable. Avoid counting millions of rows on submission.
        return [list(row) for row in c.execute(
            "SELECT id,sha256,events_parsed FROM evidence_files WHERE investigation_id=? ORDER BY id", (inv,))]

    def recover(self):
        """Single local worker. Claim at most one retry before launching it."""
        retry = None
        with self.lock, closing(db.connect(self.path)) as c:
            if any(job["state"] == "running" for job in self.jobs.values()):
                return
            c.execute("BEGIN IMMEDIATE")
            rows = c.execute("""SELECT h.*,p.payload,p.retries FROM job_history h
                LEFT JOIN pending_jobs p USING(token) WHERE h.state='running' ORDER BY h.rowid""").fetchall()
            for row in rows:
                token, inv, task = row["token"], row["investigation_id"], row["task"]
                try:
                    data = json.loads(row["payload"] or "{}")
                    opts = data["options"]
                    valid = (isinstance(opts, dict) and row["retries"] == 0 and data["version"] == VERSION
                             and c.execute("SELECT 1 FROM investigations WHERE id=?", (inv,)).fetchone()
                             and data["scope"] == self._scope(c, inv))
                    if valid and task == "import":
                        path = Path(opts["path"]).resolve(strict=True)
                        valid = (path.is_relative_to((PROJECT_ROOT / "data/uploads").resolve())
                                 and path.is_file() and bool(opts.get("upload_digest")))
                except (ValueError, TypeError, KeyError, OSError, RuntimeError):
                    valid = False
                if valid and retry is None:
                    c.execute("UPDATE pending_jobs SET retries=1 WHERE token=?", (token,))
                    retry = self._job(token, inv, opts, task)
                    retry.update(stage="Restarting after interruption")
                else:
                    c.execute("UPDATE job_history SET state='interrupted',detail='Review before restarting' WHERE token=?",
                              (token,))
                    c.execute("DELETE FROM pending_jobs WHERE token=?", (token,))
            c.commit()
            if retry:
                self._launch(retry)

    def _launch(self, job):
        self.jobs[job["token"]] = job
        threading.Thread(target=self._work, args=(job,), daemon=True).start()

    @staticmethod
    def _job(token, inv, options, task):
        return dict(token=token, task=task, inv=inv, options=options, state="running", stage="Counting events",
                    percent=0, started=time.monotonic(), cancel=False, total=None)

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
            job = self._job(token, inv, options, task)
            with closing(db.connect(self.path)) as c:
                c.execute("INSERT INTO job_history(token,investigation_id,task,state) VALUES(?,?,?,'running')",
                          (token, inv, task))
                data = dict(version=VERSION, options=options, scope=self._scope(c, inv))
                c.execute("INSERT INTO pending_jobs(token,payload) VALUES(?,?)", (token, json.dumps(data)))
                c.commit()
            self._launch(job)
            return token

    def status(self, token, inv, cancel=False):
        with self.lock:
            job = self.jobs.get(token)
            if not job or job["inv"] != inv:
                return None
            if cancel and job["state"] == "running" and job["percent"] < 99:
                job["cancel"] = True
            result = dict(job, elapsed=round(job.get("finished", time.monotonic()) - job["started"], 1))

        if cancel and result["cancel"]:
            # Never wait on the SQLite writer while holding the progress lock.
            with closing(db.connect(self.path)) as c:
                c.execute("DELETE FROM pending_jobs WHERE token=?", (token,))
                c.commit()
        return result

    def _work(self, job):
        def committed(c):
            progress("Committing results", 99)
            c.execute("UPDATE job_history SET state='done',detail='Results committed' WHERE token=?", (job["token"],))
            c.execute("DELETE FROM pending_jobs WHERE token=?", (job["token"],))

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
                    c.execute("DELETE FROM pending_jobs WHERE token=?", (job["token"],))
                    c.commit()
            except Exception:
                logging.exception("Could not record job completion")

        try:
            opts = job["options"]
            with closing(db.connect(self.path, factory=db.WorkerConnection)) as conn:
                conn.before_commit = committed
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
