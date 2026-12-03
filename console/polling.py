"""نخ پس‌زمینه وضعیت‌سنجی: هر POLL_INTERVAL ثانیه همه‌ی کلاینت‌ها را چک می‌کند."""
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor

import config
from . import database as db

_started = False
_lock = threading.Lock()


def start():
    """نخ وضعیت‌سنجی را یک‌بار راه می‌اندازد (daemon)."""
    global _started
    with _lock:
        if _started or not config.POLL_ENABLED:
            return
        _started = True
    t = threading.Thread(target=_loop, name="client-poller", daemon=True)
    t.start()


def _loop():
    while True:
        try:
            poll_all()
        except Exception:
            traceback.print_exc()
        time.sleep(config.POLL_INTERVAL)


def poll_all():
    """همه‌ی کلاینت‌ها را موازی چک می‌کند (import های سنگین داخل تابع)."""
    from .winrm_client import poll_one
    rows = db.thread_query("SELECT hostname FROM clients")
    hosts = [r["hostname"] for r in rows]
    if not hosts:
        return
    with ThreadPoolExecutor(max_workers=max(1, config.POLL_WORKERS)) as pool:
        list(pool.map(poll_one, hosts))
