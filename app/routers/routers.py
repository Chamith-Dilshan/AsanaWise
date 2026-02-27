from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app import schemas, auth, user_model
from app.auth import get_current_user
from app.databse import get_db
from app.schemas import UserLogin

router = APIRouter(prefix="/users", tags=["Users"])

@router.post("/register")
def register(user: schemas.UserCreate, db: Session = Depends(get_db)):

    existing_user = db.query(user_model.User).filter(user_model.User.email == user.email).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="Email already registered")

    hashed_pw = auth.hash_password(user.password)

    new_user = user_model.User(
        username=user.username,
        email=str(user.email),
        hashed_password=hashed_pw
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return {"message": "User created successfully"}

@router.post("/login")
def login(user: UserLogin, db: Session = Depends(get_db)):
    db_user = db.query(user_model.User).filter(user_model.User.email == user.email).first()

    if not db_user:
        raise HTTPException(status_code=400, detail="Invalid credentials")

    # Make sure hashed_password is a string
    hashed_pw = db_user.hashed_password
    if not isinstance(hashed_pw, str):
        raise HTTPException(status_code=500, detail="Invalid user record")

    if not auth.verify_password(user.password, hashed_pw):
        raise HTTPException(status_code=400, detail="Invalid credentials")

    # Create JWT token
    token = auth.create_access_token({"sub": str(db_user.id)})
    return {"access_token": token, "token_type": "bearer"}

@router.get("/me")
def read_me(current_user: user_model.User = Depends(get_current_user)):
    """
    Returns the current authenticated user.
    """
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email
    }