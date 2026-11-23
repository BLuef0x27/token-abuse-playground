"""token-abuse-playground: a deliberately vulnerable JWT, OAuth, and session lab.

This package exposes the FastAPI application at module level so that
`uvicorn app:app` works from the project root, exactly as documented in the
README. Import `create_app` instead when you need an isolated instance (the
test suite does that to build vulnerable and secure configurations).
"""

from app.main import app, create_app

__all__ = ["app", "create_app"]
