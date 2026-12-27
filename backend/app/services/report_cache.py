"""Small per-application cache for non-personal aggregate reports."""

import asyncio
from collections import OrderedDict
from time import monotonic


class ReportCache:
    def __init__(self, capacity=128, ttl=30, clock=monotonic):
        self.capacity = capacity
        self.ttl = ttl
        self.clock = clock
        self.entries = OrderedDict()
        self.locks = [asyncio.Lock() for _ in range(32)]

    async def get(self, key, load, refresh=False):
        async with self.locks[hash(key) % len(self.locks)]:
            cached = self.entries.get(key)
            if not refresh and cached and cached[0] > self.clock():
                self.entries.move_to_end(key)
                return cached[1]
            data = await load()
            self.entries[key] = (self.clock() + self.ttl, data)
            self.entries.move_to_end(key)
            if len(self.entries) > self.capacity:
                self.entries.popitem(last=False)
            return data
