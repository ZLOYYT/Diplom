from fastapi import FastAPI, HTTPException, Depends
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker, Session
import bcrypt
from datetime import datetime, timedelta
from typing import Optional, List
from pydantic import BaseModel, Field
from dotenv import load_dotenv
import os
import uvicorn
import httpx
import re

from auth import create_access_token, get_current_user_id, AuthService, verify_token

load_dotenv()

# --- Конфигурация ---
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./database.db")
DEEPSEEK_API_KEY = os.getenv("DEEPSEEK_API_KEY", "")

# --- FastAPI ---
app = FastAPI(title="Finance Tracker API")

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Раздача статических файлов ---
os.makedirs("static", exist_ok=True)
app.mount("/static", StaticFiles(directory="static"), name="static")

# --- БД ---
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# Модели
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    password_hash = Column(String)

class Transaction(Base):
    __tablename__ = "transactions"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True)
    amount = Column(Float)
    type = Column(String)
    description = Column(String, nullable=True)
    date = Column(DateTime, default=datetime.now)

Base.metadata.create_all(bind=engine)

# --- Pydantic схемы ---
class TransactionCreate(BaseModel):
    amount: float = Field(gt=0)
    type: str
    description: Optional[str] = ""

class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    password: str = Field(min_length=4)

class LoginData(BaseModel):
    username: str
    password: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str
    user_id: int
    username: str
    expires_in: int

# --- Функции ---
def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# --- HTML страницы ---
@app.get("/")
async def root():
    return FileResponse("static/index.html")

@app.get("/login")
async def login_page():
    return FileResponse("static/login.html")

@app.get("/register")
async def register_page():
    return FileResponse("static/register.html")

@app.get("/analysis")
async def analysis_page():
    return FileResponse("static/analysis.html")

# --- API Эндпоинты ---

@app.post("/api/register")
async def register(user_data: UserCreate, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.username == user_data.username).first()
    if existing:
        raise HTTPException(status_code=400, detail="Пользователь уже существует")
    
    hashed_password = hash_password(user_data.password)
    user = User(username=user_data.username, password_hash=hashed_password)
    db.add(user)
    db.commit()
    db.refresh(user)
    
    return {"status": "ok", "message": "Регистрация успешна", "user_id": user.id}

@app.post("/api/login", response_model=TokenResponse)
async def login(login_data: LoginData, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == login_data.username).first()
    if not user or not verify_password(login_data.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    
    return AuthService.login_response(user.id, user.username)

@app.post("/api/logout")
async def logout():
    # JWT без сохранения на сервере, просто возвращаем успех
    return JSONResponse({"status": "ok"})

@app.get("/api/me")
async def get_current_user_info(user_id: int = Depends(get_current_user_id), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="Пользователь не найден")
    return {"id": user.id, "username": user.username}

@app.get("/api/transactions")
async def get_transactions(
    user_id: int = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    transactions = db.query(Transaction).filter(
        Transaction.user_id == user_id
    ).order_by(Transaction.date.desc()).all()
    
    return [
        {
            "id": t.id,
            "amount": t.amount,
            "type": t.type,
            "description": t.description,
            "date": t.date.isoformat()
        }
        for t in transactions
    ]

@app.post("/api/transactions")
async def create_transaction(
    transaction: TransactionCreate,
    user_id: int = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    if transaction.type not in ["income", "expense"]:
        raise HTTPException(status_code=400, detail="Тип должен быть income или expense")
    
    db_transaction = Transaction(
        user_id=user_id,
        amount=transaction.amount,
        type=transaction.type,
        description=transaction.description
    )
    db.add(db_transaction)
    db.commit()
    db.refresh(db_transaction)
    
    return {"status": "ok", "id": db_transaction.id}

@app.delete("/api/transactions/{transaction_id}")
async def delete_transaction(
    transaction_id: int,
    user_id: int = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    transaction = db.query(Transaction).filter(
        Transaction.id == transaction_id,
        Transaction.user_id == user_id
    ).first()
    
    if not transaction:
        raise HTTPException(status_code=404, detail="Транзакция не найдена")
    
    db.delete(transaction)
    db.commit()
    
    return {"status": "ok", "message": "Транзакция удалена"}

@app.post("/api/classify-transactions")
async def classify_transactions(
    user_id: int = Depends(get_current_user_id),
    db: Session = Depends(get_db)
):
    """ИИ классификация ТОЛЬКО расходов для круговой диаграммы"""
    # Получаем ТОЛЬКО расходы (expense)
    transactions = db.query(Transaction).filter(
        Transaction.user_id == user_id,
        Transaction.type == "expense"  # <-- ТОЛЬКО РАСХОДЫ
    ).order_by(Transaction.date.desc()).all()
    
    if not transactions:
        return {"categories": []}
    
    # Локальная классификация расходов
    categories = {}
    
    keywords = {
        "🍔 Еда": ["еда", "ресторан", "кафе", "продукты", "обед", "суши", "пицца", "мак", "бургер", "кофе", "завтрак", "ужин"],
        "🚗 Транспорт": ["такси", "метро", "бензин", "транспорт", "uber", "яндекс", "автобус", "маршрутка"],
        "🎬 Развлечения": ["кино", "театр", "концерт", "игры", "бар", "клуб", "боулинг", "квест"],
        "🛍️ Покупки": ["одежда", "обувь", "магазин", "ozon", "wb", "wildberries", "амазон", "техника"],
        "💊 Здоровье": ["аптека", "лекарства", "врач", "стоматолог", "анализы", "больница"],
        "🏠 Коммунальные": ["квартплата", "жкх", "свет", "вода", "газ", "отопление"],
        "📚 Образование": ["курсы", "учеба", "образование", "книги", "тренинг"],
        "📱 Связь": ["интернет", "телефон", "связь", "мобильный"]
    }
    
    for t in transactions:
        desc = (t.description or "").lower()
        category = "📦 Прочее"
        for cat, words in keywords.items():
            if any(word in desc for word in words):
                category = cat
                break
        categories[category] = categories.get(category, 0) + t.amount
    
    # Пробуем DeepSeek (только для расходов)
    if DEEPSEEK_API_KEY and len(transactions) > 0:
        try:
            tx_list = [{"amount": t.amount, "description": t.description or ""} 
                       for t in transactions[:20]]
            
            prompt = f"""Классифицируй расходы по категориям. Верни ТОЛЬКО JSON: {{"categories": [{{"name": "название", "total": сумма}}]}}
Расходы (все это траты, не доходы): {tx_list}
Категории на русском с эмодзи: Еда, Транспорт, Развлечения, Покупки, Здоровье, Коммунальные, Прочее"""
            
            async with httpx.AsyncClient(timeout=5.0) as client:
                response = await client.post(
                    "https://api.deepseek.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {DEEPSEEK_API_KEY}", "Content-Type": "application/json"},
                    json={"model": "deepseek-chat", "messages": [{"role": "user", "content": prompt}], "max_tokens": 500}
                )
                if response.status_code == 200:
                    data = response.json()
                    result_text = data["choices"][0]["message"]["content"]
                    json_match = re.search(r'\{.*\}', result_text, re.DOTALL)
                    if json_match:
                        import json
                        ai_result = json.loads(json_match.group())
                        if "categories" in ai_result:
                            return {"categories": ai_result["categories"]}
        except Exception as e:
            print(f"AI classify error: {e}")
    
    return {"categories": [{"name": k, "total": round(v, 2)} for k, v in categories.items()]}

@app.get("/api/stats")
async def get_stats(user_id: int = Depends(get_current_user_id), db: Session = Depends(get_db)):
    now = datetime.now()
    start_of_month = datetime(now.year, now.month, 1)
    
    transactions = db.query(Transaction).filter(
        Transaction.user_id == user_id,
        Transaction.date >= start_of_month
    ).all()
    
    total_income = sum(t.amount for t in transactions if t.type == "income")
    total_expense = sum(t.amount for t in transactions if t.type == "expense")
    
    return {
        "total_income": total_income,
        "total_expense": total_expense,
        "balance": total_income - total_expense,
        "transaction_count": len(transactions)
    }

@app.post("/api/analyze")
async def analyze_finances(user_id: int = Depends(get_current_user_id), db: Session = Depends(get_db)):
    """Анализ финансов через DeepSeek AI"""
    # Получаем транзакции за последние 30 дней
    month_ago = datetime.now() - timedelta(days=30)
    transactions = db.query(Transaction).filter(
        Transaction.user_id == user_id,
        Transaction.date >= month_ago
    ).all()
    
    if not transactions:
        return {"analysis": "Недостаточно данных для анализа. Добавьте хотя бы одну транзакцию за последние 30 дней."}
    
    # Считаем статистику
    total_income = sum(t.amount for t in transactions if t.type == "income")
    total_expense = sum(t.amount for t in transactions if t.type == "expense")
    balance = total_income - total_expense
    
    # Формируем промпт для DeepSeek
    prompt = f"""Ты финансовый аналитик. Проанализируй мои финансы и дай полезные советы.

Мои данные за последние 30 дней:
- Доходы: {total_income:,.2f} ₽
- Расходы: {total_expense:,.2f} ₽
- Баланс: {balance:,.2f} ₽
- Всего транзакций: {len(transactions)} (доходов: {sum(1 for t in transactions if t.type=='income')}, расходов: {sum(1 for t in transactions if t.type=='expense')})

Напиши краткий анализ (3-5 предложений) и дай 2-3 конкретных совета по улучшению финансового положения. Будь дружелюбным и практичным."""

    # Пробуем вызвать DeepSeek
    async with httpx.AsyncClient(timeout=15.0) as client:
        try:
            response = await client.post(
                "https://api.deepseek.com/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {DEEPSEEK_API_KEY}",
                    "Content-Type": "application/json"
                },
                json={
                    "model": "deepseek-chat",
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.7,
                    "max_tokens": 500
                }
            )
            
            if response.status_code == 200:
                data = response.json()
                analysis = data["choices"][0]["message"]["content"]
                return {"analysis": analysis}
            else:
                return {"analysis": f"⚠️ Ошибка API: {response.status_code}\n\nИспользую локальный анализ:\n\nДоходы: {total_income:,.2f} ₽\nРасходы: {total_expense:,.2f} ₽\nБаланс: {balance:,.2f} ₽\n\nСовет: {'Продолжайте в том же духе!' if balance >= 0 else 'Старайтесь сокращать расходы.'}"}
                
        except Exception as e:
            print(f"DeepSeek error: {e}")
            # Локальный анализ при ошибке
            advice = "У вас положительный баланс, продолжайте контролировать расходы!" if balance >= 0 else "Внимание! Расходы превышают доходы. Пересмотрите бюджет."
            analysis = f"""📊 Финансовый отчет за 30 дней:

Доходы: {total_income:,.2f} ₽
Расходы: {total_expense:,.2f} ₽
Баланс: {balance:,.2f} ₽

💡 Совет: {advice}

📌 Рекомендация: Ведите ежедневный учет трат и старайтесь откладывать 10-20% от доходов."""
            return {"analysis": analysis}

# --- Запуск ---
if __name__ == "__main__":
    print("=" * 50)
    print("Финансовый трекер с JWT запущен!")
    print("Адрес: http://127.0.0.1:8000")
    print("Документация API: http://127.0.0.1:8000/docs")
    print("=" * 50)
    uvicorn.run(app, host="127.0.0.1", port=8000)