
from __future__ import annotations
import math
import os
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime
import config
from core.constants import EventType, RiskLevel
from core.event_bus import bus
from core.logger import logger
from monitor.file_monitor import FileEvent
 
@dataclass
class Alert:
    timestamp: datetime
    severity: RiskLevel
    message: str
    score: int
    def to_dict(self) -> dict:
        return {
            "time": self.timestamp.strftime("%H:%M:%S"),
            "severity": self.severity.value,
            "message": self.message,
            "score": self.score,
        }
 
class BehaviorDetector:
    def __init__(self) -> None:
        self._window: deque[tuple[float, FileEvent]] = deque()
        self._lock = threading.Lock()
        self._last_alert_times: dict[str, float] = {}
        self._file_counter: Counter[str] = Counter()
        self.risk_score = 0
        self.risk_level = RiskLevel.SAFE
        self.alerts: list[Alert] = []
        self.total_events = 0
        self.counts = {
            "created": 0,
            "modified": 0,
            "deleted": 0,
            "renamed": 0,
            "suspicious_ext": 0,
            "synthetic": 0,
            "real": 0,
        }
        bus.subscribe("file_event", self._on_file_event)
 
    def _on_file_event(self, ev: FileEvent) -> None:
        now = time.time()
        with self._lock:
            self._window.append((now, ev))
            self._prune_window(now)
            self.total_events += 1
            self._update_counts(ev)
            self._file_counter[os.path.basename(ev.path)] += 1
            self._evaluate(now)
 
    def _prune_window(self, now: float) -> None:
        cutoff = now - config.WINDOW_SECONDS
        while self._window and self._window[0][0] < cutoff:
            self._window.popleft()
 
    def _update_counts(self, ev: FileEvent) -> None:
        mapping = {
            EventType.CREATED: "created",
            EventType.MODIFIED: "modified",
            EventType.DELETED: "deleted",
            EventType.RENAMED: "renamed",
        }
        key = mapping.get(ev.event_type)
        if key:
            self.counts[key] += 1
        self.counts["synthetic" if ev.source == "synthetic" else "real"] += 1
        if os.path.splitext(ev.path)[1].lower() in config.SUSPICIOUS_EXTENSIONS:
            self.counts["suspicious_ext"] += 1
 
    def _calc_entropy(self, path: str) -> float:
        try:
            with open(path, "rb") as f:
                data = f.read()
            if not data:
                return 0.0
            counts = Counter(data)
            total = len(data)
            return -sum((c / total) * math.log2(c / total) for c in counts.values())
        except Exception:
            return 0.0
 
    def _evaluate(self, now: float) -> None:
        events = [ev for _, ev in self._window]
        modifications = sum(1 for ev in events if ev.event_type == EventType.MODIFIED)
        creations = sum(1 for ev in events if ev.event_type == EventType.CREATED)
        renames = sum(1 for ev in events if ev.event_type == EventType.RENAMED)
        deletions = sum(1 for ev in events if ev.event_type == EventType.DELETED)
        suspicious_ext = sum(1 for ev in events if os.path.splitext(ev.path)[1].lower() in config.SUSPICIOUS_EXTENSIONS)
 
        # entropy check على الملفات المعدّلة
        high_entropy_count = 0
        for _, ev in self._window:
            if ev.event_type == EventType.MODIFIED:
                if self._calc_entropy(ev.path) > 7.0:
                    high_entropy_count += 1
 
        score = 0
        reasons: list[str] = []
        if modifications >= config.MODIFICATION_RATE_THRESHOLD:
            score += min(35, modifications * 5)
            reasons.append(f"High file modification rate: {modifications} events in {config.WINDOW_SECONDS}s")
        if creations >= config.BURST_CREATION_THRESHOLD:
            score += min(20, creations * 4)
            reasons.append(f"Burst file creation detected: {creations} files in {config.WINDOW_SECONDS}s")
        if renames >= config.RENAME_THRESHOLD:
            score += min(25, renames * 7)
            reasons.append(f"Mass rename pattern detected: {renames} rename events")
        if deletions >= config.DELETE_THRESHOLD:
            score += min(15, deletions * 5)
            reasons.append(f"Rapid delete activity detected: {deletions} delete events")
        if suspicious_ext > 0:
            score += min(25, suspicious_ext * 8)
            reasons.append(f"Suspicious extension activity detected: {suspicious_ext} file(s)")
        if high_entropy_count > 0:
            score += min(20, high_entropy_count * 8)
            reasons.append(f"High entropy detected in {high_entropy_count} modified file(s)")
 
        score = min(score, 100)
        level = RiskLevel.SAFE
        if score > config.RISK_SUSPICIOUS[1]:
            level = RiskLevel.ATTACK
        elif score > config.RISK_SAFE[1]:
            level = RiskLevel.SUSPICIOUS
        should_alert = level != RiskLevel.SAFE
        for reason in reasons:
            if should_alert:
                self._emit_alert_if_allowed(reason, level, score, now)
        self.risk_score = score
        self.risk_level = level
        bus.publish("risk_update", {
            "score": score,
            "level": level.value,
            "window_events": len(events),
            "modifications": modifications,
            "creations": creations,
            "renames": renames,
            "deletions": deletions,
            "suspicious_ext": suspicious_ext,
        })
 
    def _emit_alert_if_allowed(self, message: str, level: RiskLevel, score: int, now: float) -> None:
        last = self._last_alert_times.get(message, 0.0)
        if now - last < config.ALERT_COOLDOWN_SECONDS:
            return
        self._last_alert_times[message] = now
        alert = Alert(datetime.now(), level, message, score)
        self.alerts.append(alert)
        logger.warning(f"[{level.value}] {message} (score={score})")
        bus.publish("alert", alert)
 
    def reset(self) -> None:
        with self._lock:
            self._window.clear()
            self._last_alert_times.clear()
            self._file_counter.clear()
            self.risk_score = 0
            self.risk_level = RiskLevel.SAFE
            self.alerts.clear()
            self.total_events = 0
            for key in self.counts:
                self.counts[key] = 0
        bus.publish("risk_update", {"score": 0, "level": RiskLevel.SAFE.value})
 
    def summary(self) -> dict:
        hottest = self._file_counter.most_common(10)
        return {
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value,
            "total_events": self.total_events,
            "alert_count": len(self.alerts),
            "counts": dict(self.counts),
            "most_active_files": [{"file": name, "events": count} for name, count in hottest],
        }
