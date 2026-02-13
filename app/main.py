import secrets

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

app = FastAPI(title="CSRF Protected String Demo")

SESSIONS: set[str] = set()
PROTECTED_STRING = "TOP-SECRET-DEMO-STRING"


@app.post("/login")
async def login(username: str = Form(...)):
    if username != "victim":
        raise HTTPException(status_code=400, detail="Only demo user 'victim' is allowed")

    session_id = secrets.token_urlsafe(24)
    SESSIONS.add(session_id)

    response = RedirectResponse(url="/docs", status_code=303)
    response.set_cookie(
        key="session_id",
        value=session_id,
        httponly=True,
        samesite="lax",
    )
    return response


@app.get("/vuln/protected-string")
async def vulnerable_protected_string(request: Request):
    session_id = request.cookies.get("session_id")
    if not session_id or session_id not in SESSIONS:
        raise HTTPException(status_code=401, detail="Login required")

    return {
        "protected": PROTECTED_STRING,
        "note": "This endpoint is vulnerable to CSRF because any cross-site request can trigger it with the victim's cookie.",
    }
