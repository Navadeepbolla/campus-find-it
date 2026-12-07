from datetime import date, datetime, timedelta, timezone
from enum import Enum
import hashlib, hmac, secrets, smtplib, ssl, re
from email.message import EmailMessage
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import jwt
from jwt.exceptions import InvalidTokenError as JWTError
from pydantic import BaseModel, EmailStr, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from pwdlib import PasswordHash
from sqlalchemy import create_engine, String, Integer, Boolean, DateTime, Text, ForeignKey, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file='.env', extra='ignore')
    app_env: str = 'development'
    database_url: str = 'postgresql+psycopg://campus:replace-with-local-password@localhost:5432/campus'
    jwt_secret: str = 'dev-only-secret-change-before-deployment-32b'
    jwt_issuer: str = 'campus-lost-found'
    access_token_minutes: int = 30
    refresh_token_days: int = 14
    college_email_domains: str = ''
    smtp_host: str = ''
    smtp_port: int = 587
    smtp_username: str = ''
    smtp_password: str = ''
    smtp_from_email: str = ''
    smtp_from_name: str = 'Campus Lost & Found'
    smtp_use_tls: bool = True
    otp_ttl_minutes: int = 5
    otp_cooldown_seconds: int = 60
    otp_max_attempts: int = 5
    cors_origins: str = 'http://localhost:5173'

    @model_validator(mode='after')
    def validate_production_settings(self):
        if self.app_env.lower() == 'production':
            if self.jwt_secret == 'dev-only-secret-change-before-deployment-32b' or len(self.jwt_secret) < 32:
                raise ValueError('Production requires a unique JWT_SECRET of at least 32 characters.')
            if not self.database_url.startswith('postgresql'):
                raise ValueError('Production requires a PostgreSQL DATABASE_URL.')
            if not domains_from(self.college_email_domains):
                raise ValueError('Production requires COLLEGE_EMAIL_DOMAINS.')
            if any('localhost' in origin or '127.0.0.1' in origin for origin in self.cors_origins.split(',')):
                raise ValueError('Production CORS_ORIGINS cannot include localhost.')
        return self


def domains_from(value: str):
    return {x.strip().lower().lstrip('@') for x in value.split(',') if x.strip()}

cfg = Settings()
engine = create_engine(cfg.database_url, connect_args={'check_same_thread': False} if cfg.database_url.startswith('sqlite') else {})
SessionLocal = sessionmaker(bind=engine, autoflush=False)
class Base(DeclarativeBase): pass
class Role(str, Enum): STUDENT='student'; FACULTY='faculty'; HOD='hod'; ADMIN='admin'

class User(Base):
    __tablename__='users'
    id: Mapped[int]=mapped_column(primary_key=True)
    email: Mapped[str]=mapped_column(String(320), unique=True, index=True)
    student_id: Mapped[Optional[str]]=mapped_column(String(10), unique=True, index=True, nullable=True)
    name: Mapped[str]=mapped_column(String(160))
    password_hash: Mapped[str]=mapped_column(String(255))
    role: Mapped[str]=mapped_column(String(20), default='student')
    department: Mapped[Optional[str]]=mapped_column(String(100), nullable=True)
    verified: Mapped[bool]=mapped_column(Boolean, default=False)
    active: Mapped[bool]=mapped_column(Boolean, default=True)
    session_version: Mapped[int]=mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime]=mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))
class OTP(Base):
    __tablename__='auth_otps'
    id: Mapped[int]=mapped_column(primary_key=True)
    email: Mapped[str]=mapped_column(String(320), index=True)
    purpose: Mapped[str]=mapped_column(String(30), index=True)
    digest: Mapped[str]=mapped_column(String(64))
    expires_at: Mapped[datetime]=mapped_column(DateTime)
    attempts: Mapped[int]=mapped_column(Integer, default=0)
    consumed: Mapped[bool]=mapped_column(Boolean, default=False)
    created_at: Mapped[datetime]=mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))
class Item(Base):
    __tablename__='items'
    id: Mapped[int]=mapped_column(primary_key=True)
    owner_id: Mapped[int]=mapped_column(ForeignKey('users.id'))
    kind: Mapped[str]=mapped_column(String(10))
    title: Mapped[str]=mapped_column(String(160))
    category: Mapped[str]=mapped_column(String(80))
    description: Mapped[str]=mapped_column(Text)
    location: Mapped[str]=mapped_column(String(160))
    event_date: Mapped[str]=mapped_column(String(30))
    image_path: Mapped[Optional[str]]=mapped_column(String(500), nullable=True)
    status: Mapped[str]=mapped_column(String(30), default='open')
    department: Mapped[Optional[str]]=mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime]=mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))
class Claim(Base):
    __tablename__='claims'
    id: Mapped[int]=mapped_column(primary_key=True)
    item_id: Mapped[int]=mapped_column(ForeignKey('items.id'), index=True)
    claimant_id: Mapped[int]=mapped_column(ForeignKey('users.id'), index=True)
    evidence: Mapped[str]=mapped_column(Text)
    status: Mapped[str]=mapped_column(String(20), default='pending')
    reviewer_id: Mapped[Optional[int]]=mapped_column(Integer, nullable=True)
    review_note: Mapped[Optional[str]]=mapped_column(Text, nullable=True)
    created_at: Mapped[datetime]=mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))
    reviewed_at: Mapped[Optional[datetime]]=mapped_column(DateTime, nullable=True)

class Audit(Base):
    __tablename__='audit_logs'
    id: Mapped[int]=mapped_column(primary_key=True)
    actor_id: Mapped[Optional[int]]=mapped_column(Integer, nullable=True)
    action: Mapped[str]=mapped_column(String(100))
    detail: Mapped[str]=mapped_column(Text)
    created_at: Mapped[datetime]=mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

class RefreshSession(Base):
    __tablename__='refresh_sessions'
    id: Mapped[int]=mapped_column(primary_key=True)
    user_id: Mapped[int]=mapped_column(ForeignKey('users.id'), index=True)
    token_digest: Mapped[str]=mapped_column(String(64), unique=True, index=True)
    expires_at: Mapped[datetime]=mapped_column(DateTime, index=True)
    revoked_at: Mapped[Optional[datetime]]=mapped_column(DateTime, nullable=True)
    replaced_by_id: Mapped[Optional[int]]=mapped_column(ForeignKey('refresh_sessions.id'), nullable=True)
    created_at: Mapped[datetime]=mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

def db():
    s=SessionLocal()
    try: yield s
    finally: s.close()

def domains(): return domains_from(cfg.college_email_domains)
def valid_student_email(email: str, student_id: str) -> bool:
    """Student addresses encode the exact roll number and fixed CVR domain."""
    match = re.fullmatch(r'([0-9]{2}B81A[A-Za-z0-9]{4})@cvr\.ac\.in', email, re.IGNORECASE)
    return bool(match and match.group(1).casefold() == student_id.casefold())

def require_student_email(email: str, student_id: str):
    if not valid_student_email(email, student_id):
        raise HTTPException(400, 'Student email must match the student ID in the format XXB81AXXXX@cvr.ac.in.')

def check_domain(email: str):
    allowed=domains()
    if not allowed or email.rsplit('@',1)[-1].lower() not in allowed:
        raise HTTPException(400, 'Email must use an approved institutional domain.')
def send_email(to: str, subject: str, body: str):
    if not all([cfg.smtp_host,cfg.smtp_from_email,cfg.smtp_username,cfg.smtp_password]):
        raise HTTPException(503, 'Email delivery is not configured. Set SMTP environment variables.')
    msg=EmailMessage(); msg['Subject']=subject; msg['From']=f'{cfg.smtp_from_name} <{cfg.smtp_from_email}>'; msg['To']=to; msg.set_content(body)
    try:
        with smtplib.SMTP(cfg.smtp_host,cfg.smtp_port,timeout=15) as s:
            if cfg.smtp_use_tls: s.starttls(context=ssl.create_default_context())
            s.login(cfg.smtp_username,cfg.smtp_password); s.send_message(msg)
    except Exception as e: raise HTTPException(503, f'Email delivery failed: {type(e).__name__}')
def otp_digest(code: str, email: str, purpose: str): return hmac.new(cfg.jwt_secret.encode(),f'{email.lower()}:{purpose}:{code}'.encode(),hashlib.sha256).hexdigest()
def issue_otp(s: Session, email: str, purpose: str):
    now=datetime.now(timezone.utc)
    recent=s.scalar(select(OTP).where(OTP.email==email, OTP.purpose==purpose).order_by(OTP.id.desc()))
    if recent and (now-recent.created_at.replace(tzinfo=timezone.utc)).total_seconds() < cfg.otp_cooldown_seconds:
        raise HTTPException(429,'Please wait before requesting another code.')
    for old in s.scalars(select(OTP).where(OTP.email==email,OTP.purpose==purpose,OTP.consumed==False)): old.consumed=True
    code=f'{secrets.randbelow(1_000_000):06d}'
    row=OTP(email=email,purpose=purpose,digest=otp_digest(code,email,purpose),expires_at=now+timedelta(minutes=cfg.otp_ttl_minutes)); s.add(row); s.commit()
    send_email(email, f'{cfg.smtp_from_name}: {"verification" if purpose=="verify" else "password reset"} code', f'Your one-time code is {code}. It expires in {cfg.otp_ttl_minutes} minutes. If you did not request this, ignore this email.')
def verify_otp(s: Session,email: str,purpose: str,code: str):
    row=s.scalar(select(OTP).where(OTP.email==email,OTP.purpose==purpose,OTP.consumed==False).order_by(OTP.id.desc()))
    now=datetime.now(timezone.utc)
    if not row or row.attempts>=cfg.otp_max_attempts or row.expires_at.replace(tzinfo=timezone.utc)<now:
        raise HTTPException(400,'Code is invalid or expired.')
    row.attempts+=1
    if not hmac.compare_digest(row.digest,otp_digest(code,email,purpose)): s.commit(); raise HTTPException(400,'Code is invalid or expired.')
    row.consumed=True; s.commit()

pwd=PasswordHash.recommended()
STUDENT_ID_PATTERN=r'^[0-9]{2}B81A[A-Za-z0-9]{4}$'
class RegisterIn(BaseModel):
    email: EmailStr
    student_id: str=Field(pattern=STUDENT_ID_PATTERN)
    name: str=Field(min_length=2,max_length=160)
    password: str=Field(min_length=10)

    @model_validator(mode='after')
    def validate_student_email(self):
        if not valid_student_email(str(self.email), self.student_id):
            raise ValueError('Student email must match the student ID in the format XXB81AXXXX@cvr.ac.in.')
        return self

class EmailIn(BaseModel): email: EmailStr
class OTPIn(EmailIn): code: str=Field(pattern=r'^\d{6}$')
class ResetIn(OTPIn): new_password: str=Field(min_length=10)
class LoginIn(BaseModel): identifier: str=Field(min_length=3,max_length=320); password: str
class RefreshIn(BaseModel): refresh_token: str=Field(min_length=32,max_length=200)
class AdminUserIn(BaseModel): email: EmailStr; student_id: Optional[str]=None; name: str=Field(min_length=2,max_length=160); password: str=Field(min_length=12); role: Role; department: Optional[str]=Field(default=None,max_length=100)
class ItemIn(BaseModel): kind: str=Field(pattern='^(lost|found)$'); title: str=Field(min_length=1,max_length=160); category: str=Field(min_length=1,max_length=80); description: str=Field(min_length=1,max_length=3000); location: str=Field(min_length=1,max_length=160); event_date: date
class UserOut(BaseModel): id:int; email:str; student_id:Optional[str]; name:str; role:str; department:Optional[str]

security=HTTPBearer(auto_error=False)
def current_user(auth: HTTPAuthorizationCredentials=Depends(security), s: Session=Depends(db)):
    if not auth: raise HTTPException(401,'Authentication required.')
    try: payload=jwt.decode(auth.credentials,cfg.jwt_secret,algorithms=['HS256'],issuer=cfg.jwt_issuer); uid=int(payload['sub'])
    except (JWTError,KeyError,ValueError): raise HTTPException(401,'Invalid or expired session.')
    user=s.get(User,uid)
    if not user or not user.active or int(payload.get('sv',0))!=user.session_version: raise HTTPException(401,'Invalid or inactive account.')
    session=s.get(RefreshSession,int(payload.get('sid',0)))
    if not session or session.user_id!=user.id or session.revoked_at or session.expires_at.replace(tzinfo=timezone.utc)<=datetime.now(timezone.utc):
        raise HTTPException(401,'Invalid or expired session.')
    return user
def require(*roles):
    def dep(user:User=Depends(current_user)):
        if user.role not in roles: raise HTTPException(403,'Insufficient permissions.')
        return user
    return dep
def token(user,session_id): return jwt.encode({'sub':str(user.id),'role':user.role,'sv':user.session_version,'sid':session_id,'iss':cfg.jwt_issuer,'iat':datetime.now(timezone.utc),'exp':datetime.now(timezone.utc)+timedelta(minutes=cfg.access_token_minutes)},cfg.jwt_secret,algorithm='HS256')
def refresh_digest(raw: str): return hashlib.sha256(raw.encode()).hexdigest()
def issue_refresh(s: Session, user: User):
    raw=secrets.token_urlsafe(48)
    row=RefreshSession(user_id=user.id,token_digest=refresh_digest(raw),expires_at=datetime.now(timezone.utc)+timedelta(days=cfg.refresh_token_days))
    s.add(row); s.flush()
    return raw,row
def token_pair(s: Session, user: User):
    raw,session=issue_refresh(s,user); s.commit()
    return {'access_token':token(user,session.id),'refresh_token':raw,'token_type':'bearer','user':UserOut.model_validate(user,from_attributes=True)}
def audit(s,actor,action,detail): s.add(Audit(actor_id=actor.id if actor else None,action=action,detail=detail)); s.commit()

app=FastAPI(title='Campus Lost & Found API',version='1.0.0')
app.add_middleware(CORSMiddleware,allow_origins=[x.strip() for x in cfg.cors_origins.split(',') if x.strip()],allow_credentials=True,allow_methods=['*'],allow_headers=['*'])
@app.get('/health')
def health():
    try:
        with engine.connect() as connection:
            connection.execute(text('SELECT 1'))
    except Exception:
        raise HTTPException(503, 'Database unavailable.')
    return {'status':'ok','database':'ok','email_domains_configured':bool(domains()),'smtp_configured':bool(cfg.smtp_host and cfg.smtp_from_email)}
@app.post('/auth/register')
def register(x:RegisterIn,s:Session=Depends(db)):
    student_id=x.student_id.upper()
    if s.scalar(select(User).where(User.email==str(x.email).lower())) or s.scalar(select(User).where(User.student_id==student_id)): return {'message':'If eligible, a verification code will be sent.'}
    user=User(email=str(x.email).lower(),student_id=student_id,name=x.name,password_hash=pwd.hash(x.password),role='student',verified=False,active=False); s.add(user); s.commit()
    try: issue_otp(s,user.email,'verify')
    except Exception: s.delete(user); s.commit(); raise
    audit(s,user,'registration_started','student'); return {'message':'If eligible, a verification code will be sent.'}
@app.post('/auth/register/verify')
def register_verify(x:OTPIn,s:Session=Depends(db)):
    email=str(x.email).lower(); user=s.scalar(select(User).where(User.email==email))
    if user and user.role=='student': require_student_email(email,user.student_id or '')
    verify_otp(s,email,'verify',x.code)
    if not user: raise HTTPException(400,'Unable to complete verification.')
    user.verified=True; user.active=True; s.commit(); audit(s,user,'email_verified',''); return {'message':'Email verified. You can now sign in.'}
@app.post('/auth/login')
def login(x:LoginIn,s:Session=Depends(db)):
    ident=x.identifier.strip()
    if re.fullmatch(STUDENT_ID_PATTERN,ident,re.IGNORECASE):
        user=s.scalar(select(User).where(User.student_id==ident.upper()))
    else:
        user=s.scalar(select(User).where(User.email==ident.lower()))
    if not user or not pwd.verify(x.password,user.password_hash) or not user.verified or not user.active: raise HTTPException(401,'Invalid credentials or account not activated.')
    audit(s,user,'login',''); return token_pair(s,user)
@app.post('/auth/refresh')
def refresh(x:RefreshIn,s:Session=Depends(db)):
    now=datetime.now(timezone.utc)
    row=s.scalar(select(RefreshSession).where(RefreshSession.token_digest==refresh_digest(x.refresh_token)).with_for_update())
    if not row: raise HTTPException(401,'Invalid or expired session.')
    if row.revoked_at:
        s.query(RefreshSession).filter(RefreshSession.user_id==row.user_id,RefreshSession.revoked_at.is_(None)).update({RefreshSession.revoked_at:now},synchronize_session=False)
        s.commit()
        raise HTTPException(401,'Session reuse detected. Sign in again.')
    if row.expires_at.replace(tzinfo=timezone.utc)<=now:
        row.revoked_at=now; s.commit(); raise HTTPException(401,'Invalid or expired session.')
    user=s.get(User,row.user_id)
    if not user or not user.active or not user.verified:
        row.revoked_at=now; s.commit(); raise HTTPException(401,'Invalid or inactive account.')
    row.revoked_at=now
    raw,new_row=issue_refresh(s,user)
    row.replaced_by_id=new_row.id
    s.commit()
    return {'access_token':token(user,new_row.id),'refresh_token':raw,'token_type':'bearer','user':UserOut.model_validate(user,from_attributes=True)}
@app.post('/auth/logout')
def logout(x:RefreshIn,s:Session=Depends(db)):
    # Possession of the unguessable refresh token is the revocation credential, so logout
    # remains effective even when the short-lived access token has already expired.
    row=s.scalar(select(RefreshSession).where(RefreshSession.token_digest==refresh_digest(x.refresh_token)))
    if row and not row.revoked_at: row.revoked_at=datetime.now(timezone.utc); s.commit()
    return {'message':'Signed out.'}
@app.post('/auth/forgot-password')
def forgot(x:EmailIn,s:Session=Depends(db)):
    email=str(x.email).lower(); user=s.scalar(select(User).where(User.email==email))
    if user and user.verified and user.active:
        if user.role=='student': require_student_email(email,user.student_id or '')
        try: issue_otp(s,email,'reset')
        except HTTPException as e:
            if e.status_code!=429: raise
    return {'message':'If the account is eligible, a reset code will be sent.'}
@app.post('/auth/reset-password')
def reset(x:ResetIn,s:Session=Depends(db)):
    email=str(x.email).lower(); user=s.scalar(select(User).where(User.email==email))
    if user and user.role=='student': require_student_email(email,user.student_id or '')
    verify_otp(s,email,'reset',x.code)
    if not user: raise HTTPException(400,'Unable to complete password reset.')
    user.password_hash=pwd.hash(x.new_password)
    user.session_version+=1
    s.query(RefreshSession).filter(RefreshSession.user_id==user.id,RefreshSession.revoked_at.is_(None)).update({RefreshSession.revoked_at:datetime.now(timezone.utc)},synchronize_session=False)
    s.commit(); audit(s,user,'password_reset','');
    try: send_email(email,'Password changed',f'Hello {user.name}, your password was changed. Contact support if this was not you.')
    except HTTPException: pass
    return {'message':'Password updated. Sign in with your new password.'}
@app.get('/auth/me',response_model=UserOut)
def me(user:User=Depends(current_user)): return user
@app.post('/admin/users')
def create_user(x:AdminUserIn,s:Session=Depends(db),admin:User=Depends(require('admin'))):
    if x.role=='hod' and not x.department: raise HTTPException(400,'HOD requires a department.')
    if x.role=='student' and (not x.student_id or not re.fullmatch(STUDENT_ID_PATTERN,x.student_id,re.IGNORECASE)): raise HTTPException(400,'Student ID must match ##B81A#### (last four characters alphanumeric).')
    if x.role=='student': require_student_email(str(x.email),x.student_id or '')
    if x.role!='student' and x.student_id: raise HTTPException(400,'Student ID is only valid for student accounts.')
    if x.role!='student': check_domain(str(x.email))
    if s.scalar(select(User).where(User.email==str(x.email).lower())): raise HTTPException(409,'Account already exists.')
    if x.student_id and s.scalar(select(User).where(User.student_id==x.student_id.upper())): raise HTTPException(409,'Student ID is already assigned.')
    user=User(email=str(x.email).lower(),student_id=x.student_id.upper() if x.student_id else None,name=x.name,password_hash=pwd.hash(x.password),role=x.role.value,department=x.department,verified=True,active=True); s.add(user); s.commit(); audit(s,admin,'user_created',f'{user.role}:{user.email}'); return {'id':user.id,'role':user.role}
@app.get('/admin/users')
def users(s:Session=Depends(db),admin:User=Depends(require('admin'))):
    return [{'id':u.id,'email':u.email,'student_id':u.student_id,'name':u.name,'role':u.role,'department':u.department,'verified':u.verified,'active':u.active} for u in s.scalars(select(User)).all()]
@app.post('/items')
def create_item(x:ItemIn,s:Session=Depends(db),user:User=Depends(current_user)):
    if x.kind=='lost' and user.role!='student': raise HTTPException(403,'Only students may report lost items.')
    item=Item(owner_id=user.id,kind=x.kind,title=x.title,category=x.category,description=x.description,location=x.location,event_date=x.event_date.isoformat(),department=user.department); s.add(item); s.commit(); audit(s,user,'item_reported',f'{item.kind}:{item.id}'); return {'id':item.id,'status':item.status}
@app.get('/items')
def list_items(kind:Optional[str]=None, s:Session=Depends(db),user:User=Depends(current_user)):
    q=select(Item).where(Item.status=='open')
    if kind in ('lost','found'): q=q.where(Item.kind==kind)
    if user.role=='hod': q=q.where(Item.department==user.department)
    elif user.role=='student': q=q.where((Item.owner_id==user.id)|(Item.kind=='found'))
    rows=s.scalars(q.order_by(Item.created_at.desc())).all()
    return [{'id':i.id,'kind':i.kind,'title':i.title,'category':i.category,'description':i.description,'location':i.location,'event_date':i.event_date,'status':i.status,'department':i.department} for i in rows]
@app.get('/hod/analytics')
def hod_analytics(s:Session=Depends(db),user:User=Depends(require('hod'))):
    rows=s.scalars(select(Item).where(Item.department==user.department)).all()
    return {'department':user.department,'lost_reports':sum(i.kind=='lost' for i in rows),'found_reports':sum(i.kind=='found' for i in rows),'open_reports':sum(i.status=='open' for i in rows)}
@app.get('/admin/audit')
def audit_logs(s:Session=Depends(db),user:User=Depends(require('admin'))): return s.scalars(select(Audit).order_by(Audit.created_at.desc()).limit(500)).all()

class ClaimIn(BaseModel):
    evidence: str=Field(min_length=20,max_length=3000)
class ReviewIn(BaseModel):
    decision: str=Field(pattern='^(approve|reject)$')
    note: str=Field(min_length=3,max_length=1000)

@app.post('/items/{item_id}/claims')
def submit_claim(item_id:int,x:ClaimIn,s:Session=Depends(db),user:User=Depends(require('student'))):
    item=s.get(Item,item_id)
    if not item or item.kind!='found' or item.status!='open': raise HTTPException(404,'Found report is unavailable.')
    if item.owner_id==user.id: raise HTTPException(400,'You cannot claim your own report.')
    existing=s.scalar(select(Claim).where(Claim.item_id==item_id,Claim.claimant_id==user.id,Claim.status=='pending'))
    if existing: raise HTTPException(409,'You already have a pending claim for this report.')
    claim=Claim(item_id=item_id,claimant_id=user.id,evidence=x.evidence); s.add(claim); s.commit(); audit(s,user,'claim_submitted',str(claim.id)); return {'id':claim.id,'status':claim.status}
@app.get('/claims')
def list_claims(s:Session=Depends(db),user:User=Depends(current_user)):
    if user.role=='student': rows=s.scalars(select(Claim).where(Claim.claimant_id==user.id).order_by(Claim.created_at.desc())).all()
    elif user.role=='hod':
        rows=s.scalars(select(Claim).join(Item,Claim.item_id==Item.id).where(Item.department==user.department).order_by(Claim.created_at.desc())).all()
    else: rows=s.scalars(select(Claim).order_by(Claim.created_at.desc())).all()
    result=[]
    for c in rows:
        item=s.get(Item,c.item_id)
        may_review=user.role in ('faculty','hod','admin') and (user.role!='hod' or item.department==user.department)
        result.append({'id':c.id,'item_id':c.item_id,'status':c.status,'evidence':c.evidence if may_review or c.claimant_id==user.id else None,'review_note':c.review_note,'created_at':c.created_at.isoformat()})
    return result
@app.post('/claims/{claim_id}/review')
def review_claim(claim_id:int,x:ReviewIn,s:Session=Depends(db),user:User=Depends(require('faculty','hod','admin'))):
    c=s.get(Claim,claim_id)
    if not c: raise HTTPException(404,'Claim not found.')
    item=s.get(Item,c.item_id)
    if user.role=='hod' and item.department!=user.department: raise HTTPException(403,'This claim is outside your department.')
    if c.status!='pending' or item.status!='open': raise HTTPException(409,'Claim is no longer pending.')
    c.status='approved' if x.decision=='approve' else 'rejected'; c.reviewer_id=user.id; c.review_note=x.note; c.reviewed_at=datetime.now(timezone.utc)
    if c.status=='approved': item.status='recovery_pending'
    s.commit(); audit(s,user,'claim_reviewed',f'{claim_id}:{c.status}'); return {'id':c.id,'status':c.status}
@app.post('/claims/{claim_id}/handover')
def confirm_handover(claim_id:int,s:Session=Depends(db),user:User=Depends(require('faculty','hod','admin'))):
    c=s.get(Claim,claim_id)
    if not c or c.status!='approved': raise HTTPException(404,'Approved claim not found.')
    item=s.get(Item,c.item_id)
    if user.role=='hod' and item.department!=user.department: raise HTTPException(403,'This report is outside your department.')
    if item.status!='recovery_pending': raise HTTPException(409,'Item is not awaiting handover.')
    item.status='recovered'; c.status='recovered'; s.commit(); audit(s,user,'handover_confirmed',f'claim:{claim_id};item:{item.id}'); return {'claim_id':c.id,'item_id':item.id,'status':'recovered','recovered_at':datetime.now(timezone.utc).isoformat()}
