from collections import defaultdict
from typing import Any, Callable 
class EventBus:
    def __init__(self):
        self._subscribers: dict[str, list[Callable]] = defaultdict(list)
    def subscribe(self, event: str, callback: Callable) -> None:
        self._subscribers[event].append(callback)
    def publish(self, event: str, data: Any = None) -> None:
        for cb in self._subscribers[event]:
            try:
                cb(data)
            except Exception as exc:
                print(f"[EventBus] error in {cb}: {exc}")
bus = EventBus()