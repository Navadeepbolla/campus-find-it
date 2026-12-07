"""Focused API smoke tests. Run with `cd backend && pytest -q`."""
from fastapi.testclient import TestClient
from app.main import app, cfg
import pytest

client=TestClient(app)

def test_health_reports_database_and_configuration_without_secrets(monkeypatch):
    from sqlalchemy import create_engine
    engine=create_engine('sqlite://')
    monkeypatch.setattr('app.main.engine',engine)
    r=client.get('/health')
    assert r.status_code==200
    assert r.json()['status']=='ok'
    assert r.json()['database']=='ok'
    assert 'smtp_password' not in r.json()
    engine.dispose()


def test_health_fails_when_database_is_unavailable(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.exc import SQLAlchemyError
    class BrokenEngine:
        def connect(self): raise SQLAlchemyError('connection failed')
    monkeypatch.setattr('app.main.engine',BrokenEngine())
    assert client.get('/health').status_code==503

def test_production_settings_fail_closed_without_secure_values():
    from app.main import Settings
    with pytest.raises(Exception):
        Settings(app_env='production')
    configured=Settings(app_env='production',jwt_secret='a'*40,database_url='postgresql+psycopg://localhost/db',college_email_domains='college.example',cors_origins='https://campus.example')
    assert configured.app_env=='production'

def test_public_registration_rejects_student_email_not_bound_to_id():
    r=client.post('/auth/register',json={'email':'24B81A4X9Z@cvr.ac.in','student_id':'23B81A4X9Z','name':'Example Person','password':'CorrectHorseBatteryStaple'})
    assert r.status_code==422

def test_admin_api_rejects_anonymous_access():
    r=client.get('/admin/users')
    assert r.status_code==401

def test_hod_api_rejects_anonymous_access():
    r=client.get('/hod/analytics')
    assert r.status_code==401


def test_student_id_format_is_enforced():
    from app.main import RegisterIn
    import pytest
    valid={'email':'23b81a4x9z@CVR.ac.in','student_id':'23B81A4X9Z','name':'Example Person','password':'CorrectHorseBatteryStaple'}
    assert RegisterIn(**valid).student_id=='23B81A4X9Z'
    for email in ['person@cvr.ac.in','23B81A4X9Z@gmail.com','24B81A4X9Z@cvr.ac.in','23B81A4X9Z@other.ac.in']:
        with pytest.raises(Exception): RegisterIn(**{**valid,'email':email})
    for invalid in ['2B81A4X9Z','23B81A4X','23C81A4X9Z','23B81A4-9Z']:
        with pytest.raises(Exception): RegisterIn(**{**valid,'student_id':invalid})

def test_student_can_sign_in_with_roll_number():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.main import Base, User, pwd, db as db_dependency
    engine=create_engine('sqlite://',connect_args={'check_same_thread':False},poolclass=StaticPool)
    Base.metadata.create_all(engine)
    TestingSession=sessionmaker(bind=engine,autoflush=False)
    def override_db():
        session=TestingSession()
        try: yield session
        finally: session.close()
    with TestingSession() as session:
        session.add(User(email='23b81a4x9z@cvr.ac.in',student_id='23B81A4X9Z',name='Student',password_hash=pwd.hash('CorrectHorseBatteryStaple'),role='student',verified=True,active=True))
        session.commit()
    app.dependency_overrides[db_dependency]=override_db
    try:
        response=client.post('/auth/login',json={'identifier':'23B81A4X9Z','password':'CorrectHorseBatteryStaple'})
        assert response.status_code==200
        assert response.json()['user']['student_id']=='23B81A4X9Z'
        assert client.post('/auth/login',json={'identifier':'23B81AXXXX','password':'CorrectHorseBatteryStaple'}).status_code==401
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(engine)
        engine.dispose()


@pytest.fixture
def isolated_api(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.main import Base, db as db_dependency

    engine=create_engine('sqlite://',connect_args={'check_same_thread':False},poolclass=StaticPool)
    Base.metadata.create_all(engine)
    TestingSession=sessionmaker(bind=engine,autoflush=False)
    def override_db():
        session=TestingSession()
        try: yield session
        finally: session.close()
    sent=[]
    monkeypatch.setattr('app.main.send_email',lambda to,subject,body:sent.append((to,subject,body)))
    prior_domains=cfg.college_email_domains
    cfg.college_email_domains='approved.example'
    app.dependency_overrides[db_dependency]=override_db
    with TestClient(app) as test_client:
        yield test_client,TestingSession,sent
    cfg.college_email_domains=prior_domains
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)
    engine.dispose()


def add_user(session_factory, *, email, role, student_id=None, department=None, name='Test User', password='CorrectHorseBatteryStaple'):
    from app.main import User, pwd
    with session_factory() as session:
        user=User(email=email,student_id=student_id,name=name,password_hash=pwd.hash(password),role=role,department=department,verified=True,active=True)
        session.add(user)
        session.commit()
        return user.id


def access_token(client, identifier, password='CorrectHorseBatteryStaple'):
    response=client.post('/auth/login',json={'identifier':identifier,'password':password})
    assert response.status_code==200, response.text
    return response.json()['access_token']


def test_student_login_is_case_insensitive_and_each_role_authenticates(isolated_api):
    client,session_factory,_=isolated_api
    add_user(session_factory,email='23b81a4x9z@cvr.ac.in',role='student',student_id='23B81A4X9Z')
    for role in ('faculty','hod','admin'):
        add_user(session_factory,email=f'{role}@approved.example',role=role,department='Engineering' if role=='hod' else None)
    token=access_token(client,'23b81a4x9z')
    assert client.get('/auth/me',headers={'Authorization':f'Bearer {token}'}).json()['student_id']=='23B81A4X9Z'
    for role in ('faculty','hod','admin'):
        token=access_token(client,f'{role}@approved.example')
        assert client.get('/auth/me',headers={'Authorization':f'Bearer {token}'}).json()['role']==role


def test_refresh_tokens_rotate_and_reuse_revokes_sessions(isolated_api):
    client,session_factory,_=isolated_api
    add_user(session_factory,email='23b81a4x9z@cvr.ac.in',role='student',student_id='23B81A4X9Z')
    first=client.post('/auth/login',json={'identifier':'23B81A4X9Z','password':'CorrectHorseBatteryStaple'}).json()
    rotated=client.post('/auth/refresh',json={'refresh_token':first['refresh_token']})
    assert rotated.status_code==200
    assert client.get('/auth/me',headers={'Authorization':f"Bearer {first['access_token']}"}).status_code==401
    assert client.get('/auth/me',headers={'Authorization':f"Bearer {rotated.json()['access_token']}"}).status_code==200
    second=client.post('/auth/login',json={'identifier':'23B81A4X9Z','password':'CorrectHorseBatteryStaple'}).json()
    replay=client.post('/auth/refresh',json={'refresh_token':first['refresh_token']})
    assert replay.status_code==401 and 'reuse' in replay.json()['detail'].lower()
    assert client.post('/auth/refresh',json={'refresh_token':rotated.json()['refresh_token']}).status_code==401
    assert client.post('/auth/refresh',json={'refresh_token':second['refresh_token']}).status_code==401


def test_logout_revokes_refresh_token(isolated_api):
    client,session_factory,_=isolated_api
    add_user(session_factory,email='23b81a4x9z@cvr.ac.in',role='student',student_id='23B81A4X9Z')
    session=client.post('/auth/login',json={'identifier':'23B81A4X9Z','password':'CorrectHorseBatteryStaple'}).json()
    response=client.post('/auth/logout',json={'refresh_token':session['refresh_token']})
    assert response.status_code==200
    assert client.post('/auth/refresh',json={'refresh_token':session['refresh_token']}).status_code==401
    assert client.get('/auth/me',headers={'Authorization':f"Bearer {session['access_token']}"}).status_code==401


def test_registration_otp_password_reset_and_login(isolated_api):
    import re
    client,_,sent=isolated_api
    payload={'email':'23B81a4x9z@CVR.ac.in','student_id':'23B81A4x9z','name':'Test Student','password':'CorrectHorseBatteryStaple'}
    response=client.post('/auth/register',json=payload)
    assert response.status_code==200
    assert sent[-1][0]=='23b81a4x9z@cvr.ac.in'
    # Re-registering with different casing must not create a second account or OTP.
    duplicate=client.post('/auth/register',json={**payload,'email':'23B81A4X9Z@CVR.AC.IN','student_id':'23B81A4X9Z'})
    assert duplicate.status_code==200
    assert len(sent)==1
    verify_code=re.search(r'\b(\d{6})\b',sent[-1][2]).group(1)
    assert client.post('/auth/login',json={'identifier':'23B81A4X9Z','password':payload['password']}).status_code==401
    assert client.post('/auth/register/verify',json={'email':payload['email'],'code':verify_code}).status_code==200
    previous_session=client.post('/auth/login',json={'identifier':'23b81a4x9z','password':payload['password']}).json()
    assert previous_session['refresh_token']
    assert client.post('/auth/forgot-password',json={'email':payload['email']}).status_code==200
    reset_code=re.search(r'\b(\d{6})\b',sent[-1][2]).group(1)
    reset=client.post('/auth/reset-password',json={'email':payload['email'],'code':reset_code,'new_password':'AnotherCorrectHorseStaple'})
    assert reset.status_code==200
    assert client.get('/auth/me',headers={'Authorization':f"Bearer {previous_session['access_token']}"}).status_code==401
    assert client.post('/auth/refresh',json={'refresh_token':previous_session['refresh_token']}).status_code==401
    assert client.post('/auth/login',json={'identifier':'23B81A4X9Z','password':payload['password']}).status_code==401
    assert access_token(client,'23B81A4X9Z','AnotherCorrectHorseStaple')


def test_admin_and_hod_permissions_are_enforced_by_api(isolated_api):
    client,session_factory,_=isolated_api
    add_user(session_factory,email='23b81a4x9z@cvr.ac.in',role='student',student_id='23B81A4X9Z',department='Engineering')
    add_user(session_factory,email='hod@approved.example',role='hod',department='Engineering')
    add_user(session_factory,email='other-hod@approved.example',role='hod',department='Arts')
    add_user(session_factory,email='admin@approved.example',role='admin')
    student=access_token(client,'23B81A4X9Z')
    assert client.get('/admin/users',headers={'Authorization':f'Bearer {student}'}).status_code==403
    hod=access_token(client,'hod@approved.example')
    assert client.get('/admin/users',headers={'Authorization':f'Bearer {hod}'}).status_code==403
    assert client.get('/hod/analytics',headers={'Authorization':f'Bearer {student}'}).status_code==403
    admin=access_token(client,'admin@approved.example')
    created=client.post('/admin/users',headers={'Authorization':f'Bearer {admin}'},json={'email':'new@approved.example','name':'New Faculty','password':'StrongPassword1234','role':'faculty'})
    assert created.status_code==200
    assert client.get('/admin/users',headers={'Authorization':f'Bearer {admin}'}).status_code==200


def test_claim_evidence_stays_private_and_recovery_workflow_completes(isolated_api):
    client,session_factory,_=isolated_api
    add_user(session_factory,email='23b81a4x9z@cvr.ac.in',role='student',student_id='23B81A4X9Z',department='Engineering')
    add_user(session_factory,email='24b81a4x9z@cvr.ac.in',role='student',student_id='24B81A4X9Z',department='Engineering')
    add_user(session_factory,email='faculty@approved.example',role='faculty',department='Engineering')
    add_user(session_factory,email='25b81a4x9z@cvr.ac.in',role='student',student_id='25B81A4X9Z',department='Arts')
    owner=access_token(client,'23B81A4X9Z')
    claimant=access_token(client,'24B81A4X9Z')
    outsider=access_token(client,'25B81A4X9Z')
    faculty=access_token(client,'faculty@approved.example')
    item=client.post('/items',headers={'Authorization':f'Bearer {owner}'},json={'kind':'found','title':'Keys','category':'Keys','description':'Blue keychain','location':'Library','event_date':'2026-12-07'}).json()['id']
    evidence='The keychain has a distinctive brass tag and two house keys.'
    claim=client.post(f'/items/{item}/claims',headers={'Authorization':f'Bearer {claimant}'},json={'evidence':evidence}).json()['id']
    assert client.get('/claims',headers={'Authorization':f'Bearer {outsider}'}).json()==[]
    assert client.post(f'/claims/{claim}/review',headers={'Authorization':f'Bearer {claimant}'},json={'decision':'approve','note':'Not authorized'}).status_code==403
    assert client.post(f'/claims/{claim}/review',headers={'Authorization':f'Bearer {faculty}'},json={'decision':'approve','note':'Evidence verified'}).status_code==200
    result=client.post(f'/claims/{claim}/handover',headers={'Authorization':f'Bearer {faculty}'})
    assert result.status_code==200 and result.json()['status']=='recovered'
    assert client.get('/items',headers={'Authorization':f'Bearer {owner}'}).json()==[]


def test_hod_can_only_see_department_reports_and_claims(isolated_api):
    client,session_factory,_=isolated_api
    add_user(session_factory,email='23b81a4x9z@cvr.ac.in',role='student',student_id='23B81A4X9Z',department='Engineering')
    add_user(session_factory,email='24b81a4x9z@cvr.ac.in',role='student',student_id='24B81A4X9Z',department='Arts')
    add_user(session_factory,email='26b81a4x9z@cvr.ac.in',role='student',student_id='26B81A4X9Z',department='Engineering')
    add_user(session_factory,email='eng-hod@approved.example',role='hod',department='Engineering')
    eng=access_token(client,'23B81A4X9Z')
    arts=access_token(client,'24B81A4X9Z')
    hod=access_token(client,'eng-hod@approved.example')
    for token,title in ((eng,'Engineering item'),(arts,'Arts item')):
        response=client.post('/items',headers={'Authorization':f'Bearer {token}'},json={'kind':'found','title':title,'category':'Other','description':'Found at campus','location':'Campus','event_date':'2026-12-07'})
        assert response.status_code==200
    reports=client.get('/items',headers={'Authorization':f'Bearer {hod}'}).json()
    assert [row['title'] for row in reports]==['Engineering item']
    analytics=client.get('/hod/analytics',headers={'Authorization':f'Bearer {hod}'}).json()
    assert analytics['found_reports']==1 and analytics['department']=='Engineering'
    arts_item=client.get('/items',headers={'Authorization':f'Bearer {arts}'}).json()[0]
    eng_claimant=access_token(client,'26B81A4X9Z')
    claim=client.post(f"/items/{arts_item['id']}/claims",headers={'Authorization':f'Bearer {eng_claimant}'},json={'evidence':'A unique detail that can only identify this Arts item.'}).json()['id']
    assert client.post(f'/claims/{claim}/review',headers={'Authorization':f'Bearer {hod}'},json={'decision':'approve','note':'Outside department'}).status_code==403
