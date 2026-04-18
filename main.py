import os
import secrets
import sqlite3
from typing import Optional, Dict, List
from datetime import datetime, timedelta

from fastapi import FastAPI, HTTPException, Depends, Request, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from passlib.context import CryptContext
from jose import JWTError, jwt
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

# ==========================================
# КОНФИГУРАЦИЯ ОКРУЖЕНИЯ (ЗАДАНИЕ 6.3)
# ==========================================
# Проверяем переменную среды MODE. По умолчанию DEV.
APP_MODE = os.getenv("MODE", "DEV").upper()

if APP_MODE == "PROD":
    # В продакшене документация полностью отключена (возвращает 404)
    app = FastAPI(title="KR3 Prod API", docs_url=None, redoc_url=None, openapi_url=None)
else:
    # В разработке документация доступна
    app = FastAPI(title="KR3 Dev API")

# ==========================================
# ОСНОВНЫЕ НАСТРОЙКИ
# ==========================================

SECRET_KEY = "super-secret-key-for-jwt-kr3"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Настройка хеширования паролей (PassLib + Bcrypt)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Настройка Rate Limiter (Задание 6.5)
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# In-memory база данных пользователей (Задания 6.2, 6.5, 7.1)
fake_users_db: Dict[str, dict] = {}

# ==========================================
# МОДЕЛИ ДАННЫХ (Pydantic)
# ==========================================

class UserCreate(BaseModel):
    username: str
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str

class SqlUserRegister(BaseModel):
    username: str
    password: str

# ==========================================
# ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ
# ==========================================

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def get_user(db: dict, username: str):
    if username in db:
        return db[username]
    return None

def authenticate_user(db: dict, username: str, password: str):
    """
    Задание 6.2 & 6.5: Безопасная аутентификация.
    Использует secrets.compare_digest для защиты от тайминг-атак при поиске юзера.
    """
    stored_user = None
    # Имитация безопасного поиска по ключам словаря
    for uname in db.keys():
        if secrets.compare_digest(uname, username):
            stored_user = db[uname]
            break
            
    if not stored_user:
        return False
    
    if not verify_password(password, stored_user["hashed_password"]):
        return False
        
    return stored_user

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

async def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception
        
    user = get_user(fake_users_db, username=username)
    if user is None:
        raise credentials_exception
    return user

def require_role(required_role: str):
    """
    Задание 7.1: Декоратор зависимости для проверки роли (RBAC).
    """
    async def role_checker(current_user: dict = Depends(get_current_user)):
        # Админ имеет доступ ко всему, остальные только если роль совпадает
        if current_user["role"] != "admin" and current_user["role"] != required_role:
            raise HTTPException(status_code=403, detail="Not enough permissions")
        return current_user
    return role_checker

# ==========================================
# ЗАДАНИЯ 6.2, 6.5, 7.1: AUTH, JWT, RBAC, RATE LIMIT
# ==========================================

@app.post("/register", status_code=status.HTTP_201_CREATED, tags=["Auth & RBAC"])
@limiter.limit("1/minute") # Задание 6.5: Rate limit для регистрации
def register(request: Request, user_data: UserCreate):
    """
    Задание 6.5: Регистрация с хешированием.
    Задание 7.1: Первый пользователь получает роль 'admin', остальные 'user'.
    """
    if user_data.username in fake_users_db:
        raise HTTPException(status_code=409, detail="User already exists")
    
    hashed_pw = get_password_hash(user_data.password)
    
    # Определяем роль
    role = "admin" if len(fake_users_db) == 0 else "user"
    
    new_user = {
        "username": user_data.username,
        "hashed_password": hashed_pw,
        "role": role
    }
    fake_users_db[user_data.username] = new_user
    
    return {"message": f"New user {user_data.username} created with role {role}"}

@app.post("/login", response_model=Token, tags=["Auth & RBAC"])
@limiter.limit("5/minute") # Задание 6.5: Rate limit для логина
def login_for_access_token(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
    """
    Задание 6.4 & 6.5: Логин через OAuth2 и выдача JWT.
    """
    user = authenticate_user(fake_users_db, form_data.username, form_data.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user["username"], "role": user["role"]}, 
        expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}

@app.get("/protected_resource", tags=["RBAC"])
def protected_resource(current_user: dict = Depends(get_current_user)):
    """
    Задание 7.1: Доступен любому авторизованному пользователю.
    """
    return {"message": f"Access granted for {current_user['username']} ({current_user['role']})"}

@app.post("/admin_only", tags=["RBAC"])
def admin_action(current_user: dict = Depends(require_role("admin"))):
    """
    Задание 7.1: Доступно только админу.
    """
    return {"message": f"Admin action performed by {current_user['username']}"}

@app.get("/user_only", tags=["RBAC"])
def user_action(current_user: dict = Depends(require_role("user"))):
    """
    Задание 7.1: Доступно юзеру и админу.
    """
    return {"message": f"User action performed by {current_user['username']}"}

# ==========================================
# ЗАДАНИЕ 8.1: SQLITE (RAW SQL)
# ==========================================

DATABASE_NAME = "users_db.sqlite"

def get_db_connection():
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_db_sqlite():
    """Создание таблицы users, если её нет"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

# Инициализируем БД при старте приложения
init_db_sqlite()

@app.post("/sqlite_register", tags=["Task 8.1 SQLite"])
def sqlite_register(user_data: SqlUserRegister):
    """
    Задание 8.1: Регистрация пользователя в SQLite через raw SQL.
    Пароль хешируется для безопасности, хотя в ТЗ сказано "можно в открытом виде".
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        hashed_pw = get_password_hash(user_data.password)
        
        cursor.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (user_data.username, hashed_pw)
        )
        conn.commit()
        return {"message": "User registered successfully in SQLite!"}
        
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="User already exists in SQLite DB")
    finally:
        conn.close()

@app.get("/sqlite_users", tags=["Task 8.1 SQLite"])
def get_all_sqlite_users():
    """Проверка содержимого базы (для тестирования)"""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username FROM users")
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

# Корневой маршрут для удобства
@app.get("/", tags=["Root"])
def read_root():
    return {"message": "Welcome to KR3 API. Go to /docs for documentation."}