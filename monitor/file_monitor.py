
from __future__ import annotations
import os
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
from watchdog.events import FileSystemEventHandler, FileSystemEvent
from watchdog.observers import Observer
import config
from core.event_bus import bus
from core.logger import logger
from core.constants import EventType
@dataclass
class FileEvent:
    event_type: EventType
    path: str
    timestamp: datetime = field(default_factory=datetime.now)
    extra: str = ""      
    source: str = "real"    
    def to_dict(self) -> dict:
        return {
            "event_type": self.event_type.value,
            "path":       os.path.basename(self.path),
            "full_path":  self.path,
            "timestamp":  self.timestamp.strftime("%H:%M:%S"),
            "extra":      self.extra,
            "source":     self.source,
        }
class _Handler(FileSystemEventHandler):
    def _emit(self, etype: EventType, src: str, extra: str = ""):
        ev = FileEvent(event_type=etype, path=src, extra=extra, source="real")
        logger.info(f"{etype.value}: {src}" + (f" -> {extra}" if extra else ""))
        bus.publish("file_event", ev)
    def on_created(self, event: FileSystemEvent):
        if not event.is_directory:
            self._emit(EventType.CREATED, event.src_path)
    def on_modified(self, event: FileSystemEvent):
        if not event.is_directory:
            self._emit(EventType.MODIFIED, event.src_path)
    def on_deleted(self, event: FileSystemEvent):
        if not event.is_directory:
            self._emit(EventType.DELETED, event.src_path)
    def on_moved(self, event: FileSystemEvent):
        if not event.is_directory:
            self._emit(EventType.RENAMED, event.src_path, event.dest_path)
class FileMonitor:
    _observer: Optional.Observer = None
    def __init__(self):
        self._observer = None
        self._running = False
    @property
    def is_running(self) -> bool:
        return self._running
    def start(self):
        if self._running:
            return
        self._observer = Observer()
        self._observer.schedule(_Handler(), config.SANDBOX_DIR, recursive=True)
        self._observer.start()
        self._running = True
        logger.info(f"Monitoring started -> {config.SANDBOX_DIR}")
        bus.publish("monitor_status", {"running": True})
    def stop(self):
        if not self._running or self._observer is None:
            return
        self._observer.stop()
        self._observer.join()
        self._running = False
        logger.info("Monitoring stopped.")
        bus.publish("monitor_status", {"running": False})
