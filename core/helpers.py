from __future__ import annotations
import os
from datetime import datetime
import config
from core.logger import logger
def ensure_sandbox() -> str:
    os.makedirs(config.SANDBOX_DIR, exist_ok=True)
    return config.SANDBOX_DIR
def _safe_path(name: str) -> str:
    sandbox = os.path.abspath(ensure_sandbox())
    path = os.path.abspath(os.path.join(sandbox, name))
    if not path.startswith(sandbox):
        raise ValueError("Attempted to access a path outside sandbox")
    return path
def prepare_sandbox(file_count: int = 15, overwrite: bool = False) -> int:
    ensure_sandbox()
    created = 0
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for i in range(1, file_count + 1):
        path = _safe_path(f"demo_file_{i:03d}.txt")
        if overwrite or not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(
                    "Safe demo file for the defensive detection project.\n"
                    f"Created: {timestamp}\n"
                    f"Index: {i}\n"
                    "All activity in this folder is synthetic and for classroom use only.\n"
                )
            created += 1
    logger.info(f"Sandbox prepared with {created} files at {config.SANDBOX_DIR}")
    return created
def list_sandbox_files(include_locked: bool = True) -> list[str]:
    ensure_sandbox()
    files: list[str] = []
    for name in sorted(os.listdir(config.SANDBOX_DIR)):
        path = _safe_path(name)
        if os.path.isfile(path):
            if include_locked or not name.endswith(".locked"):
                files.append(path)
    return files
def reset_sandbox() -> int:
    ensure_sandbox()
    removed = 0
    for name in os.listdir(config.SANDBOX_DIR):
        path = _safe_path(name)
        if os.path.isfile(path):
            os.remove(path)
            removed += 1
    logger.info(f"Sandbox reset complete. Removed {removed} files from {config.SANDBOX_DIR}")
    return removed