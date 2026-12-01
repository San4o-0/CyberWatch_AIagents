from fastapi import FastAPI

from app.api import actions, auth, chat, checks, system

app = FastAPI(title="CyberWatch API", version="0.1.0")

app.include_router(auth.router)
app.include_router(chat.router)
app.include_router(actions.router)
app.include_router(checks.router)
app.include_router(system.router)
