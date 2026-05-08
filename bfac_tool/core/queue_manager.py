"""Queue-based job distribution system.

Implements a multiprocessing-safe job queue for distributing
scan targets across worker processes:
- Queue-based task distribution
- Concurrent worker consumption
- Backpressure support
- Graceful shutdown
"""

import multiprocessing
import multiprocessing.synchronize
import signal
import time
from typing import Optional, Union

from bfac_tool.core.engine import execute_scan, ScanResult
from bfac_tool.utils.logging_config import get_logger, WorkerLogger
from bfac_tool.utils.rate_limiter import (
    TokenBucketRateLimiter,
    NoOpRateLimiter,
    create_rate_limiter,
)


logger = get_logger("queue")

# Sentinel value to signal workers to stop
_POISON_PILL = None


class ScanJob:
    """A scan job to be placed in the work queue.

    Attributes:
        target_url: URL to scan.
        level: Scan depth level.
        timeout: Request timeout in seconds.
        bfac_path: Custom BFAC binary path.
    """

    def __init__(
        self,
        target_url: str,
        level: int = 3,
        timeout: int = 120,
        bfac_path: Optional[str] = None,
    ) -> None:
        self.target_url = target_url
        self.level = level
        self.timeout = timeout
        self.bfac_path = bfac_path


def _worker_process(
    worker_id: str,
    job_queue: multiprocessing.Queue,  # type: ignore[type-arg]
    result_queue: multiprocessing.Queue,  # type: ignore[type-arg]
    rate_limit: float,
    shutdown_event: multiprocessing.synchronize.Event,
) -> None:
    """Worker process that consumes jobs from the queue.

    Runs in a separate process. Continuously pulls jobs from the
    job queue, executes scans, and puts results in the result queue.

    Args:
        worker_id: Unique identifier for this worker.
        job_queue: Queue to consume jobs from.
        result_queue: Queue to put results into.
        rate_limit: Rate limit in requests per second.
        shutdown_event: Event to signal graceful shutdown.
    """
    signal.signal(signal.SIGINT, signal.SIG_IGN)

    w_logger = WorkerLogger(worker_id=worker_id)
    w_logger.info("Worker started")

    limiter: Union[TokenBucketRateLimiter, NoOpRateLimiter] = create_rate_limiter(rate_limit)

    while not shutdown_event.is_set():
        try:
            job = job_queue.get(timeout=1.0)
        except Exception:
            continue

        if job is _POISON_PILL:
            w_logger.info("Received shutdown signal")
            break

        if not isinstance(job, ScanJob):
            w_logger.warning(f"Invalid job type: {type(job)}")
            continue

        w_logger.set_target(job.target_url)
        w_logger.info(f"Processing: {job.target_url}")

        try:
            result = execute_scan(
                target_url=job.target_url,
                worker_id=worker_id,
                bfac_path=job.bfac_path,
                level=job.level,
                timeout=job.timeout,
                rate_limiter=limiter,
            )
            result_queue.put(result)
        except Exception as e:
            w_logger.error(f"Worker error: {e}")
            result_queue.put(
                ScanResult(
                    target_url=job.target_url,
                    success=False,
                    error=str(e),
                    worker_id=worker_id,
                )
            )

    w_logger.info("Worker stopped")


class ScanQueue:
    """Queue manager for distributing scan jobs across workers.

    Manages the lifecycle of worker processes and job distribution.

    Args:
        num_workers: Number of parallel worker processes.
        rate_limit: Global rate limit in requests per second.
        max_queue_size: Maximum job queue size (backpressure).
    """

    def __init__(
        self,
        num_workers: int = 5,
        rate_limit: float = 0,
        max_queue_size: int = 1000,
    ) -> None:
        self._num_workers = num_workers
        self._rate_limit = rate_limit
        self._job_queue: multiprocessing.Queue = multiprocessing.Queue(  # type: ignore[type-arg]
            maxsize=max_queue_size
        )
        self._result_queue: multiprocessing.Queue = multiprocessing.Queue()  # type: ignore[type-arg]
        self._shutdown_event = multiprocessing.Event()
        self._workers: list[multiprocessing.Process] = []
        self._started = False

    def start_workers(self) -> None:
        """Start all worker processes."""
        if self._started:
            return

        logger.info(f"Starting {self._num_workers} worker(s)")

        for i in range(self._num_workers):
            worker_id = f"worker-{i:03d}"
            proc = multiprocessing.Process(
                target=_worker_process,
                args=(
                    worker_id,
                    self._job_queue,
                    self._result_queue,
                    self._rate_limit,
                    self._shutdown_event,
                ),
                name=worker_id,
                daemon=True,
            )
            proc.start()
            self._workers.append(proc)

        self._started = True
        logger.info("All workers started")

    def submit(self, job: ScanJob) -> None:
        """Submit a scan job to the queue.

        Blocks if the queue is full (backpressure).

        Args:
            job: ScanJob to submit.
        """
        self._job_queue.put(job)

    def submit_batch(self, jobs: list[ScanJob]) -> int:
        """Submit multiple scan jobs to the queue.

        Args:
            jobs: List of ScanJobs to submit.

        Returns:
            Number of jobs submitted.
        """
        count = 0
        for job in jobs:
            self.submit(job)
            count += 1
        logger.info(f"Submitted {count} job(s) to queue")
        return count

    def collect_results(
        self, expected_count: int, timeout: float = 600.0
    ) -> list[ScanResult]:
        """Collect results from completed scans.

        Args:
            expected_count: Number of results to wait for.
            timeout: Maximum seconds to wait for all results.

        Returns:
            List of ScanResults.
        """
        results: list[ScanResult] = []
        deadline = time.monotonic() + timeout

        while len(results) < expected_count:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                logger.warning(
                    f"Timeout: collected {len(results)}/{expected_count} results"
                )
                break

            try:
                result = self._result_queue.get(timeout=min(remaining, 5.0))
                results.append(result)
                logger.info(
                    f"Result {len(results)}/{expected_count}: "
                    f"{result.target_url} - "
                    f"{'OK' if result.success else 'FAILED'}"
                )
            except Exception:
                continue

        return results

    def shutdown(self, timeout: float = 30.0) -> None:
        """Gracefully shut down all workers.

        Sends poison pills to each worker and waits for them to finish.

        Args:
            timeout: Maximum seconds to wait for workers to stop.
        """
        logger.info("Initiating graceful shutdown")
        self._shutdown_event.set()

        for _ in self._workers:
            try:
                self._job_queue.put(_POISON_PILL, timeout=2.0)
            except Exception:
                pass

        deadline = time.monotonic() + timeout
        for worker in self._workers:
            remaining = max(0, deadline - time.monotonic())
            worker.join(timeout=remaining)
            if worker.is_alive():
                logger.warning(f"Force terminating {worker.name}")
                worker.terminate()

        self._workers.clear()
        self._started = False
        logger.info("Shutdown complete")

    def run_scan(
        self,
        urls: list[str],
        level: int = 3,
        timeout: int = 120,
        bfac_path: Optional[str] = None,
    ) -> list[ScanResult]:
        """Run a complete scan session.

        Convenience method that handles the full lifecycle:
        start workers -> submit jobs -> collect results -> shutdown.

        Args:
            urls: List of target URLs to scan.
            level: Scan depth level.
            timeout: Per-target timeout in seconds.
            bfac_path: Custom BFAC binary path.

        Returns:
            List of all ScanResults.
        """
        jobs = [
            ScanJob(
                target_url=url,
                level=level,
                timeout=timeout,
                bfac_path=bfac_path,
            )
            for url in urls
        ]

        scan_timeout = max(600.0, len(urls) * timeout * 0.5)

        try:
            self.start_workers()
            self.submit_batch(jobs)
            results = self.collect_results(
                expected_count=len(jobs),
                timeout=scan_timeout,
            )
        finally:
            self.shutdown()

        return results
