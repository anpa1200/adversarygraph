"""Persistent availability checks, without changing installed services or RBAC."""
from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_session
from app.core.deployment_modules import module_for_route
from app.models.auth import DeploymentModuleState


async def disabled_modules(db: AsyncSession) -> set[str]:
    result = await db.execute(
        select(DeploymentModuleState.key).where(DeploymentModuleState.enabled.is_(False))
    )
    return set(result.scalars())


async def require_enabled_module(request: Request, db: AsyncSession = Depends(get_session)) -> None:
    route = request.scope.get("route")
    module = module_for_route(getattr(route, "path", request.url.path))
    if module is not None and await db.scalar(
        select(DeploymentModuleState.key).where(
            DeploymentModuleState.key == module, DeploymentModuleState.enabled.is_(False)
        )
    ):
        raise HTTPException(404, "This module is disabled.")
