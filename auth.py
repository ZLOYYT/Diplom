import os
from datetime import datetime, timedelta
from typing import Optional
from jose import JWTError, jwt
from fastapi import HTTPException, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from dotenv import load_dotenv

load_dotenv()

# Конфигурация из .env
SECRET_KEY = os.getenv("SECRET_KEY", "your-secret-key-change-me")
ALGORITHM = os.getenv("ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "1440"))

security = HTTPBearer()

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Создание JWT токена"""
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def decode_token(token: str) -> dict:
    """Декодирование JWT токена"""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except JWTError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Неверный токен: {str(e)}",
            headers={"WWW-Authenticate": "Bearer"},
        )

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    """Валидация токена из заголовка Authorization"""
    token = credentials.credentials
    return decode_token(token)

def get_current_user_id(payload: dict = Depends(verify_token)) -> int:
    """Получение user_id из токена"""
    user_id = payload.get("sub")
    if user_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверный формат токена",
        )
    return int(user_id)

class AuthService:
    """Сервис для работы с аутентификацией"""
    
    @staticmethod
    def login_response(user_id: int, username: str) -> dict:
        """Формирование ответа с токеном"""
        access_token = create_access_token(data={"sub": str(user_id), "username": username})
        return {
            "access_token": access_token,
            "token_type": "bearer",
            "user_id": user_id,
            "username": username,
            "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60
        }
    
    @staticmethod
    def verify_and_get_user(db, token: str):
        """Проверка токена и получение пользователя"""
        payload = decode_token(token)
        user_id = payload.get("sub")
        if not user_id:
            return None
        from main import User  # Импорт здесь чтобы избежать циклической зависимости
        return db.query(User).filter(User.id == int(user_id)).first()