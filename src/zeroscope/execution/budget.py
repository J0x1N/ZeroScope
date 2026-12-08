"""One load budget per target, from which every tool takes its settings.

ZeroScope runs one operation at a time against a target (execution.lock), so the connections open
at once are those of the operation in progress. The budget therefore bounds each operation by the
same two numbers: connections waiting at once, and new probes or requests per second.
"""

import math
from dataclasses import dataclass

from zeroscope.execution import nmap, web
from zeroscope.execution.runtime import ExecutionError


@dataclass(frozen=True)
class Preset:
    rate: int  # new probes or requests per second
    parallelism: int  # Nmap probes waiting for an answer
    threads: int  # Gobuster workers
    delay_ms: int  # minimum wait of each Gobuster worker between requests
    pause: float  # seconds between two follow-up queries


PRESETS = {
    "normal": Preset(nmap.MAX_RATE, nmap.MAX_PARALLELISM, web.DEFAULT_THREADS, 0, 0.0),
    "low": Preset(100, 8, 2, 100, 1.0),  # fragile hosts and unstable tunnels
}


@dataclass(frozen=True)
class Budget:
    load: str
    rate: int
    parallelism: int
    threads: int
    delay_ms: int
    pause: float

    @property
    def limits(self) -> nmap.Limits:
        return nmap.Limits(self.rate, self.parallelism).validate()

    @property
    def connections(self) -> int:
        """The most connections any single operation may hold open."""
        return max(self.parallelism, self.threads)

    def describe(self, *, paths: bool) -> str:
        text = f"nmap at most {self.rate} probes/s and {self.parallelism} waiting for an answer"
        if paths:
            text += f"; gobuster {self.threads} workers"
            if self.delay_ms:
                text += f", {self.delay_ms} ms delay"
        if self.pause:
            text += f"; {self.pause:g}s between queries"
        return text

    def describe_web(self) -> str:
        """The same budget for the standalone web command."""
        text = (
            f"gobuster {self.threads} workers, {self.delay_ms} ms delay each; other requests one "
            f"at a time, {max(self.pause * 1000, self.delay_ms):.0f} ms apart"
        )
        return text + f" (at most about {self.rate} requests/s)"

    def summary(self) -> dict:
        return {
            "load": self.load,
            "max_rate": self.rate,
            "nmap_parallelism": self.parallelism,
            "gobuster_threads": self.threads,
            "gobuster_delay_ms": self.delay_ms,
            "pause_seconds": self.pause,
        }


def resolve(
    load: str = "normal",
    *,
    rate: int | None = None,
    parallelism: int | None = None,
    threads: int | None = None,
    delay_ms: int | None = None,
    connections: int | None = None,
) -> Budget:
    """Preset, then explicit options, then the overall connection ceiling."""
    if load not in PRESETS:
        raise ExecutionError("--load accepts: " + ", ".join(PRESETS) + ".")
    preset = PRESETS[load]
    rate = preset.rate if rate is None else rate
    parallelism = preset.parallelism if parallelism is None else parallelism
    threads = preset.threads if threads is None else threads
    if connections is not None:
        if connections < 1:
            raise ExecutionError("--max-connections must be at least 1.")
        parallelism, threads = min(parallelism, connections), min(threads, connections)
    nmap.Limits(rate, parallelism).validate()
    if delay_ms is None:
        # Workers that each wait this long cannot exceed the shared rate.
        delay_ms = max(preset.delay_ms, math.ceil(1000 * threads / rate))
    return Budget(load, rate, parallelism, threads, delay_ms, preset.pause)
