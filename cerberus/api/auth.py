"""API authentication and server-side identity resolution.

Security model
--------------
Identity and role are established **server-side** from an authenticated API key,
never from the request body. A caller cannot escalate by asserting a different
``role`` in the payload — the trusted :class:`Actor` returned by
:func:`current_actor` always wins for authorization.

Auth is **on by default**. For the offline demo/tests, set
``CERBERUS_AUTH_DISABLED=true``; in that mode the actor is taken from the request
body (clearly a dev-only convenience, documented in ``.env.example``).

API keys are a JSON map ``{api_key: {"principal_id": ..., "role": ...}}`` supplied
via ``CERBERUS_API_KEYS``; when unset, the documented ``DEV_API_KEYS`` defaults
apply so local runs work out of the box.
"""

from __future__ import annotations

import hmac

from fastapi import Depends, Header, HTTPException, Request, status

from cerberus.config import Settings, get_settings
from cerberus.models.enums import ActorRole
from cerberus.models.requests import Actor


class AuthenticatedPrincipal:
    """The trusted identity resolved from an API key (or dev-mode body actor)."""

    def __init__(self, principal_id: str, role: ActorRole, via: str):
        self.principal_id = principal_id
        self.role = role
        self.via = via  # "api_key" | "dev_mode"

    def to_actor(self, attributes: dict | None = None) -> Actor:
        return Actor(actor_id=self.principal_id, role=self.role, attributes=attributes or {})


def _resolve_key(settings: Settings, api_key: str | None) -> AuthenticatedPrincipal:
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing API key",
            headers={"WWW-Authenticate": settings.api_key_header},
        )
    keys = settings.effective_api_keys()
    # Constant-time comparison over all configured keys. We never `break` on a
    # match so the loop cost does not reveal how far in the map a valid key sits;
    # on a miss we do a symmetric dummy compare so hit/miss timing is comparable.
    matched: dict[str, str] | None = None
    for known_key, entry in keys.items():
        if hmac.compare_digest(known_key, api_key):
            matched = entry
    if matched is None:
        hmac.compare_digest(api_key, api_key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid API key",
            headers={"WWW-Authenticate": settings.api_key_header},
        )
    entry = matched
    try:
        role = ActorRole(entry["role"])
    except (KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="misconfigured API key entry",
        ) from exc
    return AuthenticatedPrincipal(principal_id=entry["principal_id"], role=role, via="api_key")


async def authenticate(
    request: Request,
    settings: Settings = Depends(get_settings),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> AuthenticatedPrincipal:
    """Resolve the authenticated principal.

    In dev mode (auth disabled), trust the request body's actor if present so the
    offline demo/tests keep working; otherwise fall back to the readonly dev
    principal. In secure mode (default), require a valid API key -> 401 on failure.
    """
    if settings.auth_disabled:
        body_actor = await _peek_body_actor(request)
        if body_actor is not None:
            return AuthenticatedPrincipal(
                principal_id=body_actor.actor_id, role=body_actor.role, via="dev_mode"
            )
        return AuthenticatedPrincipal(
            principal_id="dev-anonymous", role=ActorRole.READONLY, via="dev_mode"
        )

    return _resolve_key(settings, x_api_key)


async def _peek_body_actor(request: Request) -> Actor | None:
    """Best-effort extraction of the actor from the JSON body (dev mode only).

    Caches the parsed body on the request so downstream body parsing still works.
    """
    try:
        body = await request.json()
    except Exception:
        return None
    if not isinstance(body, dict):
        return None
    actor_data = body.get("actor")
    if not isinstance(actor_data, dict):
        return None
    try:
        return Actor(**actor_data)
    except Exception:
        return None


async def current_actor(
    principal: AuthenticatedPrincipal = Depends(authenticate),
) -> Actor:
    """The trusted Actor used for authorization decisions (server-side identity)."""
    return principal.to_actor()


def require_approver(settings: Settings, principal: AuthenticatedPrincipal) -> None:
    """Enforce that the principal may approve/deny (separation of duties)."""
    if principal.role not in settings.approver_roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"role '{principal.role.value}' is not permitted to resolve approvals; "
                f"requires one of: {[r.value for r in settings.approver_roles]}"
            ),
        )
