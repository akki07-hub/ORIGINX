import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pymongo.errors import OperationFailure

from app.core.config import BACKEND_DIR, settings
from app.core.db import ensure_schema, make_client
from app.core.security import CSRF_HEADER, CSRF_VALUE
from app.routers import auth, demo, insights, integrations, investigations, reports

log = logging.getLogger("originx")


@asynccontextmanager
async def lifespan(app: FastAPI):
    client = make_client()
    app.state.db = client[settings.mongo_db]
    try:
        await ensure_schema(app.state.db)
    except OperationFailure as e:
        if e.code != 13:  # 13 = Unauthorized: the least-privilege app user can't manage schema; setup_db.py does
            raise
        log.info("Schema is managed by scripts/setup_db.py (app user has no schema privileges)")
    settings.storage_dir.mkdir(parents=True, exist_ok=True)
    yield
    await client.close()


app = FastAPI(title="ORIGINX API", version="1.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=[settings.frontend_origin], allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])


@app.middleware("http")
async def csrf_guard(request: Request, call_next):
    # Cross-site forms cannot set custom headers, so this header (plus SameSite cookies) blocks CSRF.
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.url.path.startswith("/api/") \
            and request.headers.get(CSRF_HEADER) != CSRF_VALUE:
        return JSONResponse({"detail": "Missing CSRF header"}, status_code=403)
    if int(request.headers.get("content-length") or 0) > (settings.max_upload_mb + 2) * 1024 * 1024:
        return JSONResponse({"detail": f"Request larger than {settings.max_upload_mb} MB"}, status_code=413)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("Unhandled error on %s", request.url.path)  # path only: never log email content
    return JSONResponse({"detail": "Internal error"}, status_code=500)


@app.get("/api/health")
async def health(request: Request):
    await request.app.state.db.command("ping")
    return {"status": "ok"}


for r in (auth, investigations, insights, reports, demo, integrations):
    app.include_router(r.router)

# In production the built frontend is served from this same origin, so the session cookie never crosses sites.
DIST = BACKEND_DIR.parent / "frontend" / "dist"
if DIST.is_dir():
    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str):
        if path.startswith("api/"):
            return JSONResponse({"detail": "Not found"}, status_code=404)
        f = (DIST / path).resolve()
        if path and f.is_file() and DIST.resolve() in f.parents:  # never serve files outside dist/
            return FileResponse(f)
        return FileResponse(DIST / "index.html")  # client-side routes like /investigations/<id>
