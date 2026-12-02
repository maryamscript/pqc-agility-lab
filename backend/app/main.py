
from fastapi import FastAPI

from app.routes.benchmark import router as benchmark_router
from app.routes.cbom import router as cbom_router
from app.routes.scanner import router as scanner_router
from app.routes.simulation import router as simulation_router


app = FastAPI(
    title="PQC-Agility-Lab",
    description="Post-Quantum Crypto-Agility Framework",
    version="1.0.0"
)


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "PQC-Agility-Lab Backend",
        "message": "Backend is running successfully"
    }


app.include_router(scanner_router)
app.include_router(cbom_router)
app.include_router(benchmark_router)
app.include_router(simulation_router)
