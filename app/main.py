"""GI Care Portal: a deliberately vulnerable virtual-care patient portal for security training.

Synthetic data only. Do not deploy.
"""
import logging

from fastapi import FastAPI

from app import config
from app.routes import auth, labs, oidc, patients, providers

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
    handlers=[logging.FileHandler(config.LOG_PATH), logging.StreamHandler()],
)

app = FastAPI(title="GI Care Portal (training)", version="0.1.0")
app.include_router(auth.router)
app.include_router(oidc.router)
app.include_router(patients.router)
app.include_router(providers.router)
app.include_router(labs.router)


@app.get("/health")
def health():
    return {"status": "ok"}
