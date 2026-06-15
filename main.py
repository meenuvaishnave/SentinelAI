from fastapi import FastAPI
from routes import router as log_router

from database import engine
from models import Base

Base.metadata.create_all(bind=engine)

app = FastAPI(title="SentinelAI")

app.include_router(log_router)

@app.get("/")
def home():
    return {"message": "SentinelAI Backend Running"}