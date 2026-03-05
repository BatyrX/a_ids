from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from passlib.context import CryptContext
from app.core.database import get_db
from app.models.user import User
from app.models.token import Token
from app.core.security import create_access_token
from app.schemas.auth import Login, Token as TokenSchema
from datetime import datetime, timedelta

router = APIRouter()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

@router.post("/login", response_model=TokenSchema)
def login(form: Login, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == form.username).first()
    if not user or not pwd_context.verify(form.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Неверный логин/пароль")
    
    access_token = create_access_token(data={"sub": user.username})
    expires = datetime.utcnow() + timedelta(days=1)
    token = Token(token=access_token, user_id=user.id, expires=expires)
    db.add(token)
    db.commit()
    return {"access_token": access_token, "token_type": "bearer"}