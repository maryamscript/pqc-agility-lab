from fastapi import APIRouter, Query

from app.benchmark.runner import run_benchmarks

router = APIRouter(tags=["Benchmark"])


@router.get("/benchmark")
def benchmark(
    include_crypto: bool = Query(
        default=False,
        description="Also time RSA/ECC (and ML-KEM if installed). Slower.",
    ),
    repeats: int = Query(default=3, ge=1, le=20),
):
    """Run scanner accuracy and throughput benchmarks."""

    return run_benchmarks(include_crypto=include_crypto, repeats=repeats)
