"""Process queued scan jobs in a separate local worker."""
import logging
from contextlib import contextmanager
from sqlite3 import OperationalError
from threading import Event, Thread
from time import sleep

from ..services.scans import analyze_upload
from .job_queue import LEASE_SECONDS, claim, finish, renew

logger = logging.getLogger(__name__)


@contextmanager
def keep_claim(job):
    stopped = Event()

    def heartbeat():
        while not stopped.wait(LEASE_SECONDS / 3):
            try:
                if not renew(job):
                    return
            except OperationalError:
                logger.exception("Could not renew scan job %s", job["id"])

    thread = Thread(target=heartbeat, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stopped.set()
        thread.join()


def run_once():
    job = claim()
    if job is None:
        return False
    try:
        with keep_claim(job):
            report = analyze_upload(job["body"], job["name"], job["ranker"], job["project_id"])
    except (ValueError, ImportError) as error:
        finish(job, error=str(error))
    except Exception:
        logger.exception("Scan job %s failed", job["id"])
        finish(job, error="Scan failed. Check the worker terminal for details.")
    else:
        finish(job, report=report)
    return True


def run(once=False):
    try:
        while True:
            worked = run_once()
            if once:
                return
            if not worked:
                sleep(1)
    except KeyboardInterrupt:
        return
