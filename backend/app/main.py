from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.routes import router
from app.api.operations import router as operations_router
from app.core.config import settings
from app.core.security import hash_password
from app.db.session import Base, SessionLocal, engine
from app.detection.engine import seed_rules
from app.models.entities import User

@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_rules(db)
        admin = db.query(User).filter(User.email == settings.bootstrap_admin_email.lower()).first()
        if not admin:
            db.add(User(email=settings.bootstrap_admin_email.lower(), password_hash=hash_password(settings.bootstrap_admin_password), role="admin"))
            db.commit()
    finally:
        db.close()
    yield

app = FastAPI(title=settings.app_name, version="0.1.0", description="Modular security event monitoring and threat detection API.", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=settings.allowed_origins, allow_credentials=True, allow_methods=["GET","POST","PATCH"], allow_headers=["Authorization","Content-Type"])
app.include_router(router, prefix=settings.api_v1_prefix)
app.include_router(operations_router, prefix=settings.api_v1_prefix)

@app.get("/")
def root():
    return {"name":settings.app_name,"version":"0.1.0","docs":"/docs","health":f"{settings.api_v1_prefix}/health"}
