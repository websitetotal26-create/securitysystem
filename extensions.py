from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, scoped_session, sessionmaker


class Base(DeclarativeBase):
    pass


login_manager = LoginManager()
csrf = CSRFProtect()
db_session = scoped_session(sessionmaker(expire_on_commit=False))
_engine = None


def sqlalchemy_database_uri(uri):
    if uri.startswith("postgres://"):
        return "postgresql+psycopg://" + uri.removeprefix("postgres://")
    if uri.startswith("postgresql://"):
        return "postgresql+psycopg://" + uri.removeprefix("postgresql://")
    return uri


def configure_database(uri):
    global _engine

    db_session.remove()
    if _engine is not None:
        _engine.dispose()
    engine = create_engine(sqlalchemy_database_uri(uri), future=True)
    _engine = engine
    db_session.configure(bind=engine)
    Base.metadata.create_all(engine)
    return engine
