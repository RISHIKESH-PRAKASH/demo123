import pytest
import os
from shield.db.models import Company, User, Base
from shield.db.database import engine, SessionLocal
from passlib.context import CryptContext

@pytest.fixture
def db_session():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    yield db
    db.close()
    Base.metadata.drop_all(bind=engine)

def test_company_and_user_creation(db_session):
    company = Company(name="Test Corp")
    db_session.add(company)
    db_session.commit()
    db_session.refresh(company)
    
    assert company.id is not None
    assert company.name == "Test Corp"
    
    pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
    hashed = pwd_context.hash("secretpass")
    
    user = User(username="admin_user", hashed_password=hashed, role="admin", company_id=company.id)
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    
    assert user.id is not None
    assert user.username == "admin_user"
    assert user.verify_password("secretpass") == True
    assert user.verify_password("wrong") == False

def test_user_roles(db_session):
    company = Company(name="Role Corp")
    db_session.add(company)
    db_session.commit()
    
    admin = User(username="admin1", hashed_password="hash", role="admin", company_id=company.id)
    analyst = User(username="analyst1", hashed_password="hash", role="analyst", company_id=company.id)
    db_session.add_all([admin, analyst])
    db_session.commit()
    
    assert admin.role == "admin"
    assert analyst.role == "analyst"
