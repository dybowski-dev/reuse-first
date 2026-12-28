"""Retry helper with exponential backoff and full jitter, used for outbound calls."""

import random
import time

MAX_ATTEMPTS = 3


def retry(fn, *, base_delay=0.5, factor=2.0, max_delay=10.0, retry_on=(OSError,), sleep=time.sleep):
    """Call fn() until it succeeds, retrying on the given exceptions with exponential backoff and jitter."""
    attempt = 0
    while True:
        try:
            return fn()
        except retry_on:
            attempt += 1
            if attempt >= MAX_ATTEMPTS:
                raise
            delay = min(max_delay, base_delay * factor ** (attempt - 1))
            sleep(random.uniform(0, delay))
