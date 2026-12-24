# -*- coding: utf-8 -*-
"""FastAPI web app for personal Ecuadorian PAdES PDF signing."""
import hashlib
import hmac
import os
import re
import threading
import time
from collections import deque
from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, Response as RawResponse
from fastapi.staticfiles import StaticFiles

from .signer import DEFAULT_LOCATION, get_certificate_status, save_certificate, sign_pdf_pades
from .smart_place import analyze_pdf

APP_USER = os.environ.get("FIRMA_USER", "").strip()
APP_PASSWORD = os.environ.get("FIRMA_PASSWORD", "")
SECRET_KEY = os.environ.get("FIRMA_SECRET_KEY", "").strip()
COOKIE_NAME = "firma_vh_session"
# Solo desactivar para usar la app por http://localhost en un navegador que
# rechaza cookies `secure` sin HTTPS (Safari).
COOKIE_SECURE = os.environ.get("FIRMA_COOKIE_SECURE", "true").strip().lower() not in ("false", "0", "no")
SESSION_TTL = 60 * 60 * 24 * 30  # 30 days

# Límite global de intentos fallidos. No es por IP porque X-Forwarded-For se
# puede falsificar. Las sesiones ya iniciadas no se ven afectadas.
LOGIN_MAX_FAILS = 10
LOGIN_WINDOW = 15 * 60
_login_fails: deque[float] = deque()
_login_lock = threading.Lock()

STATIC_DIR = Path(__file__).parent / "static"

app = FastAPI(title="Firma VH — Firma Electrónica EC", docs_url=None, redoc_url=None)


def _sign_token(user: str, exp: int) -> str:
    payload = f"{user}:{exp}"
    sig = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def _verify_token(token: str) -> str | None:
    if not token or not SECRET_KEY:
        return None
    parts = token.split(":")
    if len(parts) != 3:
        return None
    user, exp_str, sig = parts
    try:
        exp = int(exp_str)
    except ValueError:
        return None
    if exp < int(time.time()):
        return None
    expected = _sign_token(user, exp).split(":")[2]
    if not hmac.compare_digest(sig, expected):
        return None
    return user


def require_auth(request: Request) -> str:
    user = _verify_token(request.cookies.get(COOKIE_NAME, ""))
    if not user:
        raise HTTPException(status_code=401, detail="Sesión no iniciada")
    return user


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/me")
def api_me(request: Request):
    user = _verify_token(request.cookies.get(COOKIE_NAME, ""))
    if not user:
        return {"authenticated": False}
    return {
        "authenticated": True,
        "user": user,
        "default_location": DEFAULT_LOCATION,
        "cert": get_certificate_status(),
    }


@app.post("/api/login")
def api_login(response: Response, username: str = Form(...), password: str = Form(...)):
    if not (APP_USER and APP_PASSWORD and SECRET_KEY):
        raise HTTPException(
            status_code=500,
            detail="Faltan FIRMA_USER, FIRMA_PASSWORD o FIRMA_SECRET_KEY",
        )
    with _login_lock:
        now = time.monotonic()
        while _login_fails and now - _login_fails[0] > LOGIN_WINDOW:
            _login_fails.popleft()
        if len(_login_fails) >= LOGIN_MAX_FAILS:
            raise HTTPException(
                status_code=429,
                detail="Demasiados intentos fallidos. Espera unos minutos.",
                headers={"Retry-After": str(int(LOGIN_WINDOW - (now - _login_fails[0])) + 1)},
            )
        ok_user = hmac.compare_digest(username.strip().encode("utf-8"), APP_USER.encode("utf-8"))
        ok_pass = hmac.compare_digest(password.encode("utf-8"), APP_PASSWORD.encode("utf-8"))
        if not (ok_user and ok_pass):
            _login_fails.append(now)
            raise HTTPException(status_code=401, detail="Usuario o contraseña incorrectos")
        _login_fails.clear()

    exp = int(time.time()) + SESSION_TTL
    token = _sign_token(APP_USER, exp)
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
    )
    return {"authenticated": True, "user": APP_USER, "cert": get_certificate_status()}


@app.post("/api/logout")
def api_logout(response: Response):
    response.delete_cookie(COOKIE_NAME)
    return {"authenticated": False}


@app.get("/api/cert/status")
def api_cert_status(_user: str = Depends(require_auth)):
    return get_certificate_status()


@app.post("/api/cert/configure")
async def api_cert_configure(
    password: str = Form(...),
    file: UploadFile | None = File(None),
    _user: str = Depends(require_auth),
):
    p12_bytes = await file.read() if file is not None and file.filename else None
    try:
        status = save_certificate(p12_bytes, password)
        return status
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/analyze")
async def api_analyze(
    file: UploadFile = File(...),
    _user: str = Depends(require_auth),
):
    data = await file.read()
    if not data or not data.startswith(b"%PDF"):
        raise HTTPException(status_code=400, detail="El archivo debe ser un PDF válido.")
    try:
        return await run_in_threadpool(analyze_pdf, data)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"No se pudo analizar el PDF: {exc}") from exc


@app.post("/api/sign")
async def api_sign(
    file: UploadFile = File(...),
    page: int = Form(1),
    x: float = Form(0.55),
    y: float = Form(0.80),
    w: float = Form(0.28),
    h: float = Form(0.07),
    reason: str = Form(""),
    location: str = Form(""),
    invisible: bool = Form(False),
    _user: str = Depends(require_auth),
):
    data = await file.read()
    if not data or not data.startswith(b"%PDF"):
        raise HTTPException(status_code=400, detail="El archivo debe ser un PDF válido.")
    try:
        signed = await run_in_threadpool(
            sign_pdf_pades,
            pdf_bytes=data,
            page=page,
            x=x,
            y=y,
            w=w,
            h=h,
            reason=reason.strip(),
            location=location.strip() or DEFAULT_LOCATION,
            invisible=invisible,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Error al firmar PDF: {exc}") from exc

    orig_name = file.filename or "documento.pdf"
    stem = re.sub(r"\.pdf$", "", orig_name, flags=re.IGNORECASE)
    safe_stem = re.sub(r"[^\w\-. ]+", "_", stem).strip() or "documento"
    out_name = f"{safe_stem}_firmado.pdf"

    return RawResponse(
        content=signed,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f"attachment; filename=\"{out_name}\"; filename*=UTF-8''{quote(out_name)}",
            "X-Signed-Filename": quote(out_name),
        },
    )


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/manifest.json")
def manifest():
    return FileResponse(STATIC_DIR / "manifest.json", media_type="application/manifest+json")


@app.get("/")
def index():
    return FileResponse(STATIC_DIR / "index.html")
