from sqlalchemy import Column, Integer, String
from pydantic import BaseModel, EmailStr

from app.database import Base


# --- SQLAlchemy ORM model (maps to the "users" table) ---
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)


# --- Pydantic schema for API responses (never exposes hashed_password) ---
class UserResponse(BaseModel):
    id: int
    username: str
    email: EmailStr

    model_config = {"from_attributes": True}


# --- Pydantic schema for the register request body ---
class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str