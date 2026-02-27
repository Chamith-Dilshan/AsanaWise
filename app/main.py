from fastapi import FastAPI

from app.database import Base, engine
from app.routers.auth import router as auth_router

# Create all tables on startup
Base.metadata.create_all(bind=engine)

app = FastAPI(title="YogaProject API")

app.include_router(auth_router)