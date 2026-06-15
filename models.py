from sqlalchemy import Column, Integer, String, Text
from database import Base

class Investigation(Base):

    __tablename__ = "investigations"

    id = Column(Integer, primary_key=True, index=True)

    investigation_id = Column(String, unique=True)

    timestamp = Column(String)

    threat_level = Column(String)

    failed_attempts = Column(Integer)

    suspicious_ips = Column(Text)

    analysis = Column(Text)

    uploaded_file = Column(String)

class User(Base):

    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)

    username = Column(String, unique=True)

    password = Column(String)