from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes import api_router
from app.config import settings


BASE_DIR = Path(__file__).resolve().parent
UI_DIR = BASE_DIR / "ui"

app = FastAPI(
    title="CRQ Modelling MVP",
    version=settings.APP_VERSION,
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/", include_in_schema=False)
async def dashboard() -> FileResponse:
    """
    Serve the main dashboard UI at the root path.
    """
    index_path = UI_DIR / "index.html"
    return FileResponse(index_path)


app.include_router(api_router, prefix="/api")

if UI_DIR.exists():
    # Serve all UI assets (HTML, JS, CSS, images) from /ui.
    app.mount(
        "/ui",
        StaticFiles(directory=str(UI_DIR)),
        name="ui",
    )

