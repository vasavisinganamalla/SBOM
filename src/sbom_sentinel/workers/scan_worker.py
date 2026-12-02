"""Process queued scan jobs in a separate local worker."""
import logging
from time import sleep

from ..services.scans import analyze_upload
from .job_queue import claim, finish

logger = logging.getLogger(__name__)


def run_once():
    job = claim()
    if job is None:
        return False
    try:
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
