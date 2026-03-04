from __future__ import annotations

import threading
import time
from typing import Dict, Tuple

from fastapi import HTTPException, status


_lock = threading.Lock()
_state: Dict[str, Tuple[float, int]] = {}


def enforce_rate_limit(client_ip: str, limit: int = 30, window_seconds: float = 60.0) -> None:
    """
    Very simple in-memory sliding window rate limiter.

    Keys by client IP address and counts requests in the last `window_seconds`.
    If the count exceeds `limit`, raises HTTP 429.
    """
    now = time.time()
    with _lock:
        window_start, count = _state.get(client_ip, (now, 0))
        if now - window_start > window_seconds:
            # Reset window.
            window_start, count = now, 0

        if count >= limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests. Please slow down.",
            )

        _state[client_ip] = (window_start, count + 1)

