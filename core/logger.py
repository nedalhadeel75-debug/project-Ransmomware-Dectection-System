import logging
import os
from collections import deque
from datetime import datetime
from logging.handlers import RotatingFileHandler
import config
_MAX_MEMORY = 500  
class _MemoryHandler(logging.Handler):
    """Stores recent log records in a deque."""
    def __init__(self, maxlen=_MAX_MEMORY):
        super().__init__()
        self.buffer: deque[dict] = deque(maxlen=maxlen)
    def emit(self, record: logging.LogRecord):
        self.buffer.append({
          #للتحويل من timestamp (رقم عشري يمثل الوقت منذ 1/1/1970) إلى صيغة وقتية مقروءة    
            "time":    datetime.fromtimestamp(record.created).strftime("%H:%M:%S"),
            "level":   record.levelname,
            "message": record.getMessage(),
        })
def _build_logger() -> tuple[logging.Logger, _MemoryHandler]:
    log_file = os.path.join(
        config.LOGS_DIR,
        f"detection_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    )
    logger = logging.getLogger("rds")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s",
                            datefmt="%Y-%m-%d %H:%M:%S")
    fh = RotatingFileHandler(log_file, maxBytes=5_000_000, backupCount=3, encoding='utf-8')
    fh.setFormatter(fmt)
    mem = _MemoryHandler()
    mem.setFormatter(fmt)
    logger.addHandler(fh)
    logger.addHandler(mem)
    return logger, mem
logger, _mem_handler = _build_logger()
def get_recent_logs(n: int = 100) -> list[dict]:
    entries = list(_mem_handler.buffer)
    return entries[-n:]
