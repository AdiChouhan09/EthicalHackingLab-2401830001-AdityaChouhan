"""Safe, isolated in-memory Denial-of-Service (DoS) resilience evaluator."""

import random
import statistics
import time
from typing import Any

from app.logger import audit_logger
from app.models import Finding, ModuleReport


def _simulate_phase(burst_size: int, capacity: int, rate_limit_rps: int | None) -> dict[str, Any]:
    """Simulate a burst of requests against an unprotected or rate-limited service."""
    rng = random.Random(42)
    accepted = 0
    rate_limited = 0
    dropped_overload = 0
    latencies_ms: list[float] = []

    tokens = float(capacity)
    max_tokens = float(capacity)
    queue_depth = 0

    for i in range(burst_size):
        # Legitimate user traffic is 20% of burst; flood traffic is 80%
        is_flood = (i % 5) != 0

        if rate_limit_rps is not None:
            # Refill tokens slightly per simulated 2ms tick
            tokens = min(max_tokens, tokens + (rate_limit_rps * 0.002))
            if is_flood and tokens < 1.0:
                rate_limited += 1
                latencies_ms.append(1.2 + rng.uniform(0.1, 0.8))
                continue
            if tokens >= 1.0:
                tokens -= 1.0

        # Simulate queue pressure on backend workers
        if queue_depth >= capacity:
            dropped_overload += 1
            latencies_ms.append(250.0 + rng.uniform(20.0, 120.0))
        else:
            queue_depth += 1
            base_latency = 8.0 + (queue_depth * (2.4 if rate_limit_rps is None else 0.7))
            latencies_ms.append(base_latency + rng.uniform(0.5, 4.0))
            accepted += 1
            # Simulate worker draining
            if i % 2 == 0 and queue_depth > 0:
                queue_depth -= 1

    avg_latency = round(statistics.mean(latencies_ms), 2) if latencies_ms else 0.0
    sorted_lat = sorted(latencies_ms)
    p95_idx = min(len(sorted_lat) - 1, int(0.95 * len(sorted_lat)))
    p95_latency = round(sorted_lat[p95_idx], 2) if sorted_lat else 0.0
    availability_pct = round(((accepted + rate_limited) / burst_size) * 100.0, 2) if burst_size else 100.0

    return {
        "burst_size": burst_size,
        "accepted": accepted,
        "rate_limited_429": rate_limited,
        "dropped_overload_503": dropped_overload,
        "avg_latency_ms": avg_latency,
        "p95_latency_ms": p95_latency,
        "availability_pct": availability_pct,
    }


def run_dos_evaluation(burst_size: int = 300, worker_capacity: int = 25, rate_limit_rps: int = 60) -> ModuleReport:
    """Compare unprotected vs. rate-limited service behavior under simulated DoS burst."""
    burst_size = max(50, min(burst_size, 2000))
    worker_capacity = max(5, min(worker_capacity, 200))
    rate_limit_rps = max(10, min(rate_limit_rps, 500))

    start = time.perf_counter()
    unprotected = _simulate_phase(burst_size, worker_capacity, rate_limit_rps=None)
    hardened = _simulate_phase(burst_size, worker_capacity, rate_limit_rps=rate_limit_rps)
    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)

    findings: list[Finding] = []
    if unprotected["dropped_overload_503"] > 0:
        drop_rate = round((unprotected["dropped_overload_503"] / burst_size) * 100.0, 1)
        findings.append(
            Finding(
                id="DOS-NO-RATELIMIT",
                module="dos_eval",
                title="Unprotected Endpoint Exhausted Under Simulated Burst",
                severity="HIGH" if drop_rate > 25 else "MEDIUM",
                description=(
                    f"Without rate limiting, {unprotected['dropped_overload_503']} of {burst_size} "
                    f"requests ({drop_rate}%) failed with simulated 503 overload (p95={unprotected['p95_latency_ms']} ms)."
                ),
                evidence=f"Unprotected availability: {unprotected['availability_pct']}%",
                remediation="Deploy token-bucket rate limiting, bounded worker queues, and reverse-proxy SYN/HTTP flood protection.",
                cvss_estimate=7.5,
                category="Availability & DoS",
            )
        )

    findings.append(
        Finding(
            id="DOS-HARDENED-GAIN",
            module="dos_eval",
            title="Token-Bucket Rate Limiter Mitigated Overload",
            severity="INFO",
            description=(
                f"Hardened configuration shed {hardened['rate_limited_429']} flood requests cleanly (HTTP 429) "
                f"and kept p95 latency at {hardened['p95_latency_ms']} ms."
            ),
            evidence=f"Hardened availability: {hardened['availability_pct']}% vs Unprotected: {unprotected['availability_pct']}%",
            remediation="Tune burst capacity and per-IP/token-bucket thresholds in production.",
            cvss_estimate=0.0,
            category="Resilience Verification",
        )
    )

    metrics = {
        "simulation_mode": "isolated_in_memory_sandbox",
        "elapsed_ms": elapsed_ms,
        "parameters": {
            "burst_size": burst_size,
            "worker_capacity": worker_capacity,
            "rate_limit_rps": rate_limit_rps,
        },
        "unprotected": unprotected,
        "hardened": hardened,
    }

    audit_logger.log("dos_eval", "INFO", "Completed isolated DoS resilience simulation", {
        "burst_size": burst_size,
        "unprotected_503": unprotected["dropped_overload_503"],
        "hardened_429": hardened["rate_limited_429"],
    })

    return ModuleReport(
        module="dos_eval",
        status="completed",
        summary=(
            f"Simulated {burst_size}-request DoS burst: unprotected dropped {unprotected['dropped_overload_503']} "
            f"requests; rate-limited mode preserved {hardened['availability_pct']}% availability."
        ),
        metrics=metrics,
        findings=findings,
    )
