from contextlib import asynccontextmanager

from fastapi import FastAPI

from secops.api.routes.health import router as health_router
from secops.api.routes.policy import router as policy_router
from secops.api.routes.routing import router as routing_router
from secops.audit import models as _audit_models  # noqa: F401
from secops.db import Base, engine


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="SecOps AI Control Plane",
    version="0.1.0",
    description=(
        "Local-first reference implementation for governed alert routing and policy evaluation."
    ),
    lifespan=lifespan,
)
app.include_router(health_router)
app.include_router(routing_router)
app.include_router(policy_router)
