"""Background scan/speed-test job orchestration for the local dashboard."""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from scanwifi.config import ScanConfig
from scanwifi.domain.models import (
    ScanReport,
    SortField,
    SpeedTestResult,
    VideoQualityResult,
)
from scanwifi.engine.pipeline import ScanOrchestrator
from scanwifi.storage.sqlite_repo import SqliteTrustRepository
from scanwifi.web.schemas import JobView
from scanwifi.web.speedtest import run_speedtest
from scanwifi.web.video_quality import run_video_quality_test

JobStatus = Literal["queued", "running", "completed", "failed", "cancelled"]


class JobBusyError(RuntimeError):
    """Raised when a scan or speed test is already running."""


class JobNotFoundError(KeyError):
    """Raised when a requested job does not exist or has expired."""


@dataclass(slots=True)
class Job:
    job_id: str
    kind: str
    status: JobStatus = "queued"
    progress: int = 0
    message: str = "En cola"
    error: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    report: ScanReport | None = None
    speedtest: SpeedTestResult | None = None
    video_test: VideoQualityResult | None = None
    task: asyncio.Task[None] | None = field(default=None, repr=False)

    def view(self) -> JobView:
        return JobView(
            job_id=self.job_id,
            kind=self.kind,
            status=self.status,
            progress=self.progress,
            message=self.message,
            error=self.error,
            started_at=self.started_at,
            completed_at=self.completed_at,
        )


class OperationGate:
    """Ensures only one network-heavy operation runs at a time."""

    def __init__(self) -> None:
        self._owner: tuple[str, str] | None = None
        self._lock = asyncio.Lock()

    @property
    def owner(self) -> tuple[str, str] | None:
        return self._owner

    async def acquire(self, kind: str, job_id: str) -> bool:
        async with self._lock:
            if self._owner is not None:
                return False
            self._owner = (kind, job_id)
            return True

    async def release(self, kind: str, job_id: str) -> None:
        async with self._lock:
            if self._owner == (kind, job_id):
                self._owner = None


class _BaseJobManager:
    def __init__(self, kind: str, gate: OperationGate) -> None:
        self.kind = kind
        self.gate = gate
        self.jobs: dict[str, Job] = {}

    def get_job(self, job_id: str) -> Job:
        job = self.jobs.get(job_id)
        if job is None:
            raise JobNotFoundError(job_id)
        return job

    def list_jobs(self) -> list[Job]:
        return sorted(
            self.jobs.values(),
            key=lambda job: job.started_at or datetime.min.replace(tzinfo=UTC),
            reverse=True,
        )

    async def cancel(self, job_id: str) -> Job:
        job = self.get_job(job_id)
        if job.task is not None and not job.task.done():
            job.task.cancel()
            await asyncio.sleep(0)
        return job

    def _prune_jobs(self) -> None:
        if len(self.jobs) <= 40:
            return
        finished = [
            job
            for job in self.jobs.values()
            if job.status in ("completed", "failed", "cancelled")
        ]
        finished.sort(key=lambda job: job.completed_at or datetime.min.replace(tzinfo=UTC))
        for job in finished[: max(0, len(self.jobs) - 30)]:
            self.jobs.pop(job.job_id, None)


class ScanJobManager(_BaseJobManager):
    """Runs scans in background tasks and exposes progress plus latest report."""

    def __init__(self, db_path: Path, gate: OperationGate) -> None:
        super().__init__("scan", gate)
        self.db_path = db_path
        self.latest_report: ScanReport | None = None
        self._load_latest()

    def _repository(self) -> SqliteTrustRepository:
        repo = SqliteTrustRepository(self.db_path)
        repo.initialize()
        return repo

    def _load_latest(self) -> None:
        repo = self._repository()
        self.latest_report = repo.get_latest_report()

    async def refresh_latest(self) -> ScanReport | None:
        await asyncio.to_thread(self._load_latest)
        return self.latest_report

    async def start(self, config: ScanConfig, sort_by: SortField = SortField.STATUS) -> Job:
        job = Job(job_id=uuid.uuid4().hex[:12], kind=self.kind)
        if not await self.gate.acquire(self.kind, job.job_id):
            raise JobBusyError("Ya hay un escaneo o prueba de red en curso.")
        self.jobs[job.job_id] = job
        job.task = asyncio.create_task(self._run(job, config, sort_by))
        self._prune_jobs()
        return job

    async def _run(self, job: Job, config: ScanConfig, sort_by: SortField) -> None:
        job.status = "running"
        job.started_at = datetime.now(UTC)
        job.progress = 2
        job.message = "Iniciando escaneo"
        try:
            repo = self._repository()

            def on_progress(percent: int, message: str) -> None:
                job.progress = max(job.progress, min(99, percent))
                job.message = message

            orchestrator = ScanOrchestrator(repository=repo)
            report = await orchestrator.run_scan(config, sort_by=sort_by, progress=on_progress)
            job.report = report
            self.latest_report = report
            job.status = "completed"
            job.progress = 100
            job.message = "Escaneo completado"
        except asyncio.CancelledError:
            job.status = "cancelled"
            job.message = "Escaneo cancelado"
            job.completed_at = datetime.now(UTC)
            raise
        except Exception as exc:
            job.status = "failed"
            job.error = str(exc)
            job.message = "El escaneo fallo"
            job.completed_at = datetime.now(UTC)
        finally:
            if job.completed_at is None:
                job.completed_at = datetime.now(UTC)
            await self.gate.release(self.kind, job.job_id)


class SpeedTestJobManager(_BaseJobManager):
    """Runs Speedtest.net measurement jobs in the background."""

    def __init__(self, db_path: Path, gate: OperationGate, tools_dir: Path | None = None) -> None:
        super().__init__("speedtest", gate)
        self.db_path = db_path
        self.tools_dir = tools_dir or (db_path.parent / "tools")
        self.latest_result: SpeedTestResult | None = None
        self._load_latest()

    def _repository(self) -> SqliteTrustRepository:
        repo = SqliteTrustRepository(self.db_path)
        repo.initialize()
        return repo

    def _load_latest(self) -> None:
        repo = self._repository()
        self.latest_result = repo.get_latest_speed_test()

    async def refresh_latest(self) -> SpeedTestResult | None:
        await asyncio.to_thread(self._load_latest)
        return self.latest_result

    async def start(self) -> Job:
        job = Job(job_id=uuid.uuid4().hex[:12], kind=self.kind)
        if not await self.gate.acquire(self.kind, job.job_id):
            raise JobBusyError("Ya hay un escaneo o prueba de red en curso.")
        self.jobs[job.job_id] = job
        job.task = asyncio.create_task(self._run(job))
        self._prune_jobs()
        return job

    async def _run(self, job: Job) -> None:
        job.status = "running"
        job.started_at = datetime.now(UTC)
        job.progress = 2
        job.message = "Iniciando test de velocidad"
        try:

            def on_progress(percent: int, message: str) -> None:
                job.progress = max(job.progress, min(99, percent))
                job.message = message

            result = await run_speedtest(
                progress=on_progress,
                tools_dir=self.tools_dir,
            )
            repo = self._repository()
            saved = await asyncio.to_thread(repo.save_speed_test, result)
            self.latest_result = saved
            job.speedtest = saved
            job.status = "completed"
            job.progress = 100
            job.message = "Test de velocidad completado"
        except asyncio.CancelledError:
            job.status = "cancelled"
            job.message = "Test de velocidad cancelado"
            job.completed_at = datetime.now(UTC)
            raise
        except Exception as exc:
            job.status = "failed"
            job.error = str(exc)
            job.message = "El test de velocidad fallo"
            job.completed_at = datetime.now(UTC)
        finally:
            if job.completed_at is None:
                job.completed_at = datetime.now(UTC)
            await self.gate.release(self.kind, job.job_id)


class VideoTestJobManager(_BaseJobManager):
    """Runs video quality / streaming capacity probes in the background."""

    def __init__(self, db_path: Path, gate: OperationGate) -> None:
        super().__init__("video-test", gate)
        self.db_path = db_path
        self.latest_result: VideoQualityResult | None = None
        self._load_latest()

    def _repository(self) -> SqliteTrustRepository:
        repo = SqliteTrustRepository(self.db_path)
        repo.initialize()
        return repo

    def _load_latest(self) -> None:
        repo = self._repository()
        self.latest_result = repo.get_latest_video_test()

    async def refresh_latest(self) -> VideoQualityResult | None:
        await asyncio.to_thread(self._load_latest)
        return self.latest_result

    async def start(self) -> Job:
        job = Job(job_id=uuid.uuid4().hex[:12], kind=self.kind)
        if not await self.gate.acquire(self.kind, job.job_id):
            raise JobBusyError("Ya hay un escaneo o prueba de red en curso.")
        self.jobs[job.job_id] = job
        job.task = asyncio.create_task(self._run(job))
        self._prune_jobs()
        return job

    async def _run(self, job: Job) -> None:
        job.status = "running"
        job.started_at = datetime.now(UTC)
        job.progress = 2
        job.message = "Iniciando prueba de calidad de video"
        try:

            def on_progress(percent: int, message: str) -> None:
                job.progress = max(job.progress, min(99, percent))
                job.message = message

            result = await run_video_quality_test(progress=on_progress)
            repo = self._repository()
            saved = await asyncio.to_thread(repo.save_video_test, result)
            self.latest_result = saved
            job.video_test = saved
            job.status = "completed"
            job.progress = 100
            job.message = "Prueba de calidad de video completada"
        except asyncio.CancelledError:
            job.status = "cancelled"
            job.message = "Prueba de calidad de video cancelada"
            job.completed_at = datetime.now(UTC)
            raise
        except Exception as exc:
            job.status = "failed"
            job.error = str(exc)
            job.message = "La prueba de calidad de video falló"
            job.completed_at = datetime.now(UTC)
        finally:
            if job.completed_at is None:
                job.completed_at = datetime.now(UTC)
            await self.gate.release(self.kind, job.job_id)
