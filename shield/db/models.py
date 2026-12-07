from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Boolean
from sqlalchemy.orm import relationship
import uuid
from datetime import datetime, timezone
from shield.db.database import Base
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

class Company(Base):
    __tablename__ = "companies"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, unique=True, index=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    
    users = relationship("User", back_populates="company")
    alerts = relationship("Alert", back_populates="company")

class User(Base):
    __tablename__ = "users"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    username = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    role = Column(String, default="analyst") # "admin" or "analyst"
    company_id = Column(String, ForeignKey("companies.id"))
    
    company = relationship("Company", back_populates="users")

    def verify_password(self, password: str):
        return pwd_context.verify(password, self.hashed_password)
        
    @staticmethod
    def get_password_hash(password: str):
        return pwd_context.hash(password)

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    source_ip = Column(String, index=True)
    threat_category = Column(String)
    risk_score = Column(Integer)
    risk_level = Column(String)
    evidence = Column(String)
    raw_telemetry = Column(String)
    company_id = Column(String, ForeignKey("companies.id"), nullable=True)
    
    company = relationship("Company", back_populates="alerts")
