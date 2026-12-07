"""Create the first administrator interactively. Run from backend: python -m app.bootstrap_admin"""
import getpass
from sqlalchemy import select
from .main import SessionLocal, User, check_domain, pwd
email=input('Administrator college email: ').strip().lower()
name=input('Full name: ').strip()
password=getpass.getpass('Password (12+ characters): ')
if len(password)<12: raise SystemExit('Password must contain at least 12 characters.')
check_domain(email)
with SessionLocal() as db:
    if db.scalar(select(User).where(User.email==email)): raise SystemExit('An account already uses this email.')
    db.add(User(email=email,name=name,password_hash=pwd.hash(password),role='admin',verified=True,active=True)); db.commit()
print('Administrator created. Sign in at /admin/login.')
