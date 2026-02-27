from fastapi import FastAPI
from app import user_model
from app.databse import engine
from app.routers import routers

user_model.Base.metadata.create_all(bind=engine)

app = FastAPI()

app.include_router(routers.router)

@app.get("/")
def root():
    return {"message": "Yoga Pose Correction API Running"}
