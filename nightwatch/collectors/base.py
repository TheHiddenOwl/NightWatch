import abc
import asyncio
import logging

class BaseCollector(abc.ABC):
    def __init__(self, name, config, queue, loop=None):
        self.name = name
        self.config = config
        self.queue = queue
        self.loop = loop or asyncio.get_event_loop()
        self.logger = logging.getLogger(name)

    @abc.abstractmethod
    async def run(self):
        pass

    def emit(self, event_data):
        """Thread-safe way to put events into the async queue."""
        self.loop.call_soon_threadsafe(self.queue.put_nowait, event_data)
