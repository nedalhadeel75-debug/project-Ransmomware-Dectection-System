from __future__ import annotations
import json
import os
from datetime import datetime
import config
from core.helpers import ensure_sandbox
from core.logger import logger
ACCESS_CODE = "123456"
def _safe(path: str) -> str:
    sandbox = os.path.abspath(ensure_sandbox())
    abs_path = os.path.abspath(path)
    if not abs_path.startswith(sandbox):
        raise ValueError("Path must stay inside sandbox")
    return abs_path
def _meta_path_for(path: str) -> str:
    return f"{path}.demo_meta.json"
def is_protected(path: str) -> bool:
    path = _safe(path)
    return os.path.exists(_meta_path_for(path))
def list_protected_files() -> list[str]:
    ensure_sandbox()
    protected: list[str] = []
    for name in sorted(os.listdir(config.SANDBOX_DIR)):
        full = os.path.join(config.SANDBOX_DIR, name)
        if os.path.isfile(full) and full.endswith(".locked") and os.path.exists(_meta_path_for(full)):
            protected.append(full)
    return protected
#fh = RotatingFileHandler(log_file, maxBytes=5_000_000, backupCount=3, encoding='utf-8')
def protect_file(path: str, access_code: str = ACCESS_CODE) -> str:
    path = _safe(path)
    if not os.path.exists(path) or os.path.isdir(path):
        raise FileNotFoundError(path)
    if path.endswith(".locked"):
        locked_path = path
    else:
        locked_path = f"{path}.locked"
    if is_protected(locked_path):
        return locked_path
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        original = fh.read()
    payload = {
        "original_name": os.path.basename(path),
        "locked_name": os.path.basename(locked_path),
        "protected_at": datetime.now().isoformat(),
        "content": original,
        "access_code": access_code,
    }
    with open(_meta_path_for(locked_path), "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    # Replace the visible file with a harmless notice.
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(
            "This is a protected classroom-demo file.\n"
            f"Open it from the app and enter the demo access code to view or restore content.\n"
            f"For classroom support, contact: {config.SUPPORT_EMAIL}\n"
            "This is not real encryption.\n"
        )
    if locked_path != path:
        os.rename(path, locked_path)
    logger.info(f"PROTECT demo file: {locked_path}")
    return locked_path
def preview_unlocked_content(path: str, access_code: str) -> str:
    path = _safe(path)
    meta_path = _meta_path_for(path)
    if not os.path.exists(meta_path):
        raise FileNotFoundError("Protected metadata not found")
    with open(meta_path, "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    if access_code != payload.get("access_code", ACCESS_CODE):
        raise PermissionError("Invalid access code")
    return payload.get("content", "")
def restore_protected_file(path: str, access_code: str) -> str:
    path = _safe(path)
    meta_path = _meta_path_for(path)
    if not os.path.exists(meta_path):
        raise FileNotFoundError("Protected metadata not found")
    with open(meta_path, "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    if access_code != payload.get("access_code", ACCESS_CODE):
        raise PermissionError("Invalid access code")
    restored_name = payload.get("original_name") or os.path.basename(path).removesuffix(".locked")
    restored_path = os.path.join(os.path.dirname(path), restored_name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(payload.get("content", ""))
    if restored_path != path:
        if os.path.exists(restored_path):
            base, ext = os.path.splitext(restored_path)
            i = 1
            while os.path.exists(f"{base}_restored_{i}{ext}"):
                i += 1
            restored_path = f"{base}_restored_{i}{ext}"
        os.rename(path, restored_path)
    os.remove(meta_path)
    logger.info(f"RESTORE protected file: {restored_path}")
    return restored_path
def restore_all_protected(access_code: str = ACCESS_CODE) -> int:
    count = 0
    for path in list(list_protected_files()):
        try:
            restore_protected_file(path, access_code)
            count += 1
        except Exception:
            continue
    return count
