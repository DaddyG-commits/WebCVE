# ========================= telegram_ratelimit.py ==========================
"""Token-bucket rate limiter + daily budget for Telegram Bot API exfiltration.

Enforces three independent caps so exfiltration never hits Telegram's limits:

  1. per-minute message cap   (default 20 msg/min, Telegram soft limit ~30)
  2. per-minute photo cap     (default 10 photo/min, Telegram soft limit ~20)
  3. per-day  message cap     (default 1000 msg/day, prevents daily-limit ban)

Also honors HTTP 429 `retry_after` with exponential backoff.
"""
import json
import time
import threading
import urllib.request
import urllib.error
from typing import Dict, Optional


class TokenBucket:
    """Thread-safe token bucket. `rate` tokens per `period` seconds."""

    def __init__(self, rate: int, period: float):
        self.rate = rate
        self.period = period
        self.capacity = rate
        self.tokens = float(rate)
        self.last = time.monotonic()
        self._lock = threading.Lock()

    def consume(self, n: int = 1) -> bool:
        with self._lock:
            now = time.monotonic()
            elapsed = now - self.last
            self.last = now
            self.tokens = min(self.capacity, self.tokens + elapsed * (self.rate / self.period))
            if self.tokens >= n:
                self.tokens -= n
                return True
            return False

    def wait_time(self, n: int = 1) -> float:
        """Seconds until `n` tokens are available."""
        with self._lock:
            if self.tokens >= n:
                return 0.0
            deficit = n - self.tokens
            return deficit * (self.period / self.rate)


class TelegramRateLimiter:
    """Wraps TelegramC2 send calls with rate limiting + daily budget."""

    def __init__(self, cfg,
                 daily_message_cap: int = 1000,
                 state_file: Optional[str] = None):
        self.cfg = cfg
        self.msg_bucket   = TokenBucket(cfg.max_messages_per_minute, 60.0)
        self.photo_bucket = TokenBucket(cfg.max_photos_per_minute, 60.0)
        self.daily_message_cap = int(daily_message_cap)
        self.state_file = state_file
        self._lock = threading.Lock()
        self._day = time.strftime("%Y-%m-%d", time.gmtime())
        self._daily_count = self._load_state()

    # ---------- daily budget persistence ----------
    def _load_state(self) -> int:
        if not self.state_file:
            return 0
        try:
            with open(self.state_file, "r") as f:
                data = json.load(f)
            if data.get("day") == self._day:
                return int(data.get("count", 0))
        except Exception:
            pass
        return 0

    def _save_state(self):
        if not self.state_file:
            return
        try:
            with open(self.state_file, "w") as f:
                json.dump({"day": self._day, "count": self._daily_count}, f)
        except Exception:
            pass

    def _roll_day_if_needed(self):
        today = time.strftime("%Y-%m-%d", time.gmtime())
        if today != self._day:
            self._day = today
            self._daily_count = 0
            self._save_state()

    # ---------- public send wrappers ----------
    def send_message(self, telegram, text: str) -> Dict:
        self._roll_day_if_needed()
        if self._daily_count >= self.daily_message_cap:
            return {"sent": False, "error": "daily_message_cap_reached"}
        if not self.msg_bucket.consume():
            wait = self.msg_bucket.wait_time()
            time.sleep(wait)
            if not self.msg_bucket.consume():
                return {"sent": False, "error": "rate_limited"}
        result = telegram.send_message(text)
        self._daily_count += 1
        self._save_state()
        return self._handle_429(telegram, result, is_photo=False, payload=text)

    def send_photo(self, telegram, png_bytes: bytes, caption: str = "") -> Dict:
        self._roll_day_if_needed()
        if len(png_bytes) > self.cfg.max_photo_bytes:
            return {"sent": False, "error": "photo_too_large"}
        if not self.photo_bucket.consume():
            wait = self.photo_bucket.wait_time()
            time.sleep(wait)
            if not self.photo_bucket.consume():
                return {"sent": False, "error": "rate_limited"}
        result = telegram.send_photo(png_bytes, caption=caption)
        self._daily_count += 1
        self._save_state()
        return self._handle_429(telegram, result, is_photo=True,
                                payload=(png_bytes, caption))

    # ---------- 429 handling ----------
    def _handle_429(self, telegram, result: Dict, is_photo: bool, payload) -> Dict:
        if not self.cfg.retry_on_429:
            return result
        if result.get("status") != 429 and "Too Many Requests" not in str(result.get("error", "")):
            return result
        retry_after = 1
        err = str(result.get("error", ""))
        try:
            import re
            m = re.search(r"retry_after[^0-9]*(\d+)", err)
            if m:
                retry_after = int(m.group(1))
        except Exception:
            pass
        for attempt in range(self.cfg.max_retries):
            time.sleep(retry_after * (2 ** attempt))
            if is_photo:
                r = telegram.send_photo(payload[0], caption=payload[1])
            else:
                r = telegram.send_message(payload)
            if r.get("sent"):
                return r
        return result
