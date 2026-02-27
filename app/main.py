from typing import Annotated
from fastapi.security import OAuth2PasswordBearer

from fastapi import FastAPI, Depends
from app import user_model
from app.databse import engine
from app.routers import routers

user_model.Base.metadata.create_all(bind=engine)

app = FastAPI()

app.include_router(routers.router)

@app.get("/")
def root():
    return {"message": "Yoga Pose Correction API Running"}



oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")
@app.get("/items/")
async def read_items(token: Annotated[str, Depends(oauth2_scheme)]):
    return {"token": token}