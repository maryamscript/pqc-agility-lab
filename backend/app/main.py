
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.routes.benchmark import router as benchmark_router
from app.routes.cbom import router as cbom_router
from app.routes.scanner import router as scanner_router
from app.routes.simulation import router as simulation_router


app = FastAPI(
    title="PQC-Agility-Lab",
    description="Post-Quantum Crypto-Agility Framework",
    version="1.0.0"
)


@app.exception_handler(RequestValidationError)
def invalid_request(request: Request, error: RequestValidationError):
    """Say what is wrong without repeating the input, which may be NaN or
    broken text that cannot be written as JSON."""
    return JSONResponse(status_code=422, content={"detail": [
        {"type": item["type"], "loc": item["loc"], "msg": item["msg"]}
        for item in error.errors()
    ]})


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
