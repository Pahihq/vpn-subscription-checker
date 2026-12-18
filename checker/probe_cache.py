"""Per-cycle service results, shared only after a connection proves its exit IP."""
import copy
from concurrent.futures import Future
from threading import Lock


class ServiceProbeCache:
    def __init__(self):
        self.lock = Lock()
        self.results = {}

    def get(self, ip, run, timeout=None):
        with self.lock:
            future = self.results.get(ip)
            owner = future is None
            if owner:
                future = Future()
                self.results[ip] = future
        if owner:
            try:
                future.set_result(run())
            except BaseException as error:
                future.set_exception(error)
                raise
        return copy.deepcopy(future.result(timeout=timeout)), not owner
