import os

from dotenv import load_dotenv

load_dotenv()


class Config:
    SECRET_KEY = os.getenv("FLASK_SECRET_KEY")
    DATA_ENCRYPTION_KEY = os.getenv("DATA_ENCRYPTION_KEY")
    PUBLIC_BASE_URL = (
        os.getenv("PUBLIC_BASE_URL") or os.getenv("RENDER_EXTERNAL_URL") or ""
    ).strip().rstrip("/")
    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL", "sqlite:///airspace.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "100"))
    RECYCLE_BIN_DAYS = 30
    SHARE_EXPIRY_HOURS = 24
    SHARE_MAX_FAILED_ATTEMPTS = 5
    SHARE_LOCK_MINUTES = 15
    MAX_UPLOAD_FILES = 10
    MAX_FILE_SIZE = MAX_UPLOAD_MB * 1024 * 1024
    MAX_CONTENT_LENGTH = MAX_FILE_SIZE * MAX_UPLOAD_FILES + 1024 * 1024
    SUPABASE_URL = os.getenv("SUPABASE_URL")
    SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY")
    SUPABASE_BUCKET = os.getenv("SUPABASE_BUCKET", "airspace-vault")
    STORAGE_BACKEND = os.getenv("STORAGE_BACKEND", "supabase").lower()
    LOCAL_STORAGE_PATH = os.getenv("LOCAL_STORAGE_PATH", "storage")
    SMTP_HOST = os.getenv("SMTP_HOST")
    SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USERNAME = os.getenv("SMTP_USERNAME")
    SMTP_PASSWORD = os.getenv("SMTP_PASSWORD")
    SMTP_FROM = os.getenv("SMTP_FROM")
    SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
