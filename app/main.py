from fastapi import FastAPI
from app.models import user
from app.databse import engine
from app.routers.auth import router as auth_router

user.BaseModel.metadata.create_all(bind=engine)

app = FastAPI()

app.include_router(auth_router)