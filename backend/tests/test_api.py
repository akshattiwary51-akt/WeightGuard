from fastapi.testclient import TestClient
from app.main import app

def test_health_capabilities_and_invalid_input():
    c=TestClient(app)
    assert c.get('/api/v1/health').json()['status']=='ok'
    assert c.get('/api/v1/capabilities').status_code==200
    assert c.post('/api/v1/scans/huggingface',json={'repository':'invalid input'}).status_code==400

def test_upload_creates_report():
    c=TestClient(app)
    r=c.post('/api/v1/scans/upload',files={'files':('config.json',b'{"model_type":"demo"}','application/json')})
    assert r.status_code==200
    scan=c.get('/api/v1/scans/'+r.json()['scan_id'])
    assert scan.status_code==200
    assert scan.json()['coverage']['behavioral_analysis']=='NOT_RUN'
    assert scan.json()['summary']['agent_mode']=='RULES_BASED'

def test_scanner_failure_is_reported_partial(tmp_path,monkeypatch):
    import uuid, shutil
    import app.main as main
    scan_id=str(uuid.uuid4())
    monkeypatch.setattr(main,'inventory_directory',lambda _: (_ for _ in ()).throw(OSError('fixture failure')))
    main.execute(scan_id,{},str(tmp_path))
    report=main.load_report(scan_id)
    assert report.summary['error']=='OSError'
    assert report.coverage['static_analysis']=='PARTIAL'
    shutil.rmtree(main.ROOT/scan_id,ignore_errors=True)

def test_api_key_ownership_blocks_cross_key_report_access(monkeypatch):
    import shutil
    import app.main as main
    monkeypatch.setenv('WG_API_KEYS','owner-a,owner-b')
    c=TestClient(app)
    assert c.get('/api/v1/scans').status_code==401
    started=c.post('/api/v1/scans/upload',headers={'X-API-Key':'owner-a'},files={'files':('config.json',b'{"model_type":"demo"}','application/json')})
    assert started.status_code==200
    scan_id=started.json()['scan_id']
    assert c.get('/api/v1/scans/'+scan_id,headers={'X-API-Key':'owner-b'}).status_code==404
    assert c.get('/api/v1/scans/'+scan_id,headers={'X-API-Key':'owner-a'}).status_code==200
    shutil.rmtree(main.ROOT/scan_id,ignore_errors=True)

def test_scan_creation_rate_limit(monkeypatch):
    import app.main as main
    monkeypatch.delenv('WG_API_KEYS',raising=False)
    main._rate_buckets.clear()
    c=TestClient(app)
    for _ in range(8): assert c.post('/api/v1/scans',json={}).status_code==400
    assert c.post('/api/v1/scans',json={}).status_code==429
    main._rate_buckets.clear()


def test_synthetic_fixture_route_keeps_real_behavior_not_run():
    import shutil
    import app.main as main
    c=TestClient(app)
    created=c.post('/api/v1/scans/upload',files={'files':('config.json',b'{"model_type":"demo"}','application/json')})
    scan_id=created.json()['scan_id']
    result=c.post(f'/api/v1/scans/{scan_id}/behavioral/synthetic')
    assert result.status_code==200
    body=result.json()
    assert body['coverage']['behavioral_analysis']=='NOT_RUN'
    assert body['behavioral_demo']['analysis_type']=='SYNTHETIC_FIXTURE'
    assert body['behavioral_demo']['anomaly_detected'] is True
    shutil.rmtree(main.ROOT/scan_id,ignore_errors=True)

def test_provider_health_reports_unconfigured(monkeypatch):
    monkeypatch.delenv('WG_LLM_PROVIDER',raising=False)
    assert TestClient(app).get('/api/v1/providers/health').json()['status']=='NOT_CONFIGURED'


def test_browser_session_csrf_and_cross_user_authorization(monkeypatch):
    import hashlib,json,secrets,shutil
    import app.main as main
    def encoded(password):
        salt=secrets.token_bytes(16); digest=hashlib.scrypt(password.encode(),salt=salt,n=16384,r=8,p=1,dklen=32)
        return f'scrypt$16384$8$1${salt.hex()}${digest.hex()}'
    monkeypatch.setenv('WG_WEB_USERS',json.dumps({'alice':encoded('correct-horse-battery-staple'),'bob':encoded('another-correct-password')}))
    monkeypatch.setenv('WG_SESSION_SECRET','test-secret-that-is-long-enough-for-test')
    monkeypatch.setenv('WG_COOKIE_SECURE','false')
    monkeypatch.setenv('WG_API_KEYS','')
    main._rate_buckets.clear()
    alice=TestClient(app); bob=TestClient(app)
    login=alice.post('/api/v1/auth/login',json={'username':'alice','password':'correct-horse-battery-staple'})
    assert login.status_code==200 and login.cookies.get('wg_session')
    assert 'httponly' in login.headers['set-cookie'].lower()
    csrf=login.json()['csrf_token']
    original_cookie=login.cookies.get('wg_session')
    rotated=alice.post('/api/v1/auth/login',json={'username':'alice','password':'correct-horse-battery-staple'})
    assert rotated.status_code==200 and rotated.cookies.get('wg_session')!=original_cookie
    csrf=rotated.json()['csrf_token']
    assert alice.post('/api/v1/scans/upload',headers={'X-WG-CSRF':csrf,'Origin':'https://attacker.invalid'},files={'files':('config.json',b'{}','application/json')}).status_code==403
    assert alice.post('/api/v1/scans/upload',files={'files':('config.json',b'{}','application/json')}).status_code==403
    started=alice.post('/api/v1/scans/upload',headers={'X-WG-CSRF':csrf},files={'files':('config.json',b'{}','application/json')})
    assert started.status_code==200
    scan_id=started.json()['scan_id']
    bob_login=bob.post('/api/v1/auth/login',json={'username':'bob','password':'another-correct-password'})
    assert bob_login.status_code==200
    assert bob.get('/api/v1/scans/'+scan_id).status_code==404
    assert alice.post('/api/v1/scans/'+scan_id+'/behavioral/synthetic',headers={'X-WG-CSRF':csrf}).status_code==200
    assert alice.post('/api/v1/auth/login',json={'username':'alice','password':'wrong'}).status_code==401
    assert alice.post('/api/v1/auth/logout',headers={'X-WG-CSRF':csrf}).status_code==200
    assert alice.get('/api/v1/auth/session').status_code==401
    shutil.rmtree(main.ROOT/scan_id,ignore_errors=True)
    main._rate_buckets.clear()


def test_rate_limits_use_independent_buckets(monkeypatch):
    import app.main as main
    monkeypatch.delenv('WG_API_KEYS',raising=False)
    main._rate_buckets.clear()
    c=TestClient(app)
    for _ in range(8): assert c.get('/api/v1/health').status_code==200
    assert c.post('/api/v1/scans',json={}).status_code==400
    main._rate_buckets.clear()


def test_expired_browser_session_is_rejected(monkeypatch):
    import hashlib,json,secrets
    def encoded(password):
        salt=secrets.token_bytes(16); digest=hashlib.scrypt(password.encode(),salt=salt,n=16384,r=8,p=1,dklen=32)
        return f'scrypt$16384$8$1${salt.hex()}${digest.hex()}'
    monkeypatch.setenv('WG_WEB_USERS',json.dumps({'expired':encoded('expired-session-password')}))
    monkeypatch.setenv('WG_SESSION_SECRET','test-secret-for-expiry-check')
    monkeypatch.setenv('WG_SESSION_TTL_SECONDS','-1')
    monkeypatch.setenv('WG_COOKIE_SECURE','false')
    import app.main as main
    token,_=main._issue_session('expired')
    c=TestClient(app)
    c.cookies.set('wg_session',token,path='/api/v1')
    assert c.get('/api/v1/auth/session').status_code==401


def test_huggingface_submission_executes_repository_scan(monkeypatch):
    import asyncio,shutil
    import app.main as main
    async def ingest(repository,selected_files,max_bytes,folder,progress=None):
        (folder/'config.json').write_text('{"model_type":"tiny"}',encoding='utf-8')
        return {'repository':repository,'revision':'fixture-revision','selected_files':[],'skipped_files':[]}
    monkeypatch.setattr(main,'ingest_repository',ingest)
    c=TestClient(app)
    response=c.post('/api/v1/scans/huggingface',json={'repository':'org/model'})
    assert response.status_code==200
    scan_id=response.json()['scan_id']
    report=c.get('/api/v1/scans/'+scan_id).json()
    assert report['model']['revision']=='fixture-revision'
    assert report['coverage']['static_analysis']=='COMPLETE'
    assert any(e['phase']=='TOOL_COMPLETED' and e['status']=='COMPLETE' for e in report['agent_events'])
    shutil.rmtree(main.ROOT/scan_id,ignore_errors=True)


def test_large_huggingface_safetensors_uses_remote_header_report(monkeypatch):
    import shutil
    import app.main as main
    import app.agent as agent
    from app.schemas import RemoteHeaderInspection,RemoteTensor
    candidate={'repository_id':'owner/model','pinned_commit':'deadbeef','file_path':'snapref_moss_v4_fp8.safetensors','remote_file_size':740043664}
    async def ingest(repository,selected_files,max_bytes,folder,progress=None):
        return {'repository':repository,'revision':'deadbeef','selected_files':[],'skipped_files':[{'name':candidate['file_path'],'reason':'aggregate full-download limit exceeded'}],'remote_header_candidates':[candidate]}
    async def inspect(repo,commit,path,size):
        return RemoteHeaderInspection(status='COMPLETE',repository_id=repo,pinned_commit=commit,file_path=path,remote_file_size=size,bytes_downloaded=8192,header_validation_status='VALID',tensor_count=2,data_types=['F8_E4M3FN'],tensor_inventory=[RemoteTensor(name='adapter.weight',shape=[2,4],dtype='F8_E4M3FN',data_offsets=[0,8])])
    monkeypatch.setattr(main,'ingest_repository',ingest)
    monkeypatch.setattr(agent,'inspect_remote_safetensors_header',inspect)
    c=TestClient(app)
    created=c.post('/api/v1/scans/huggingface',json={'repository':'owner/model','download_files':[candidate['file_path']]})
    assert created.status_code==200
    scan_id=created.json()['scan_id']
    report=c.get('/api/v1/scans/'+scan_id).json()
    assert report['remote_header_inspections'][0]['analysis_type']=='REMOTE_HEADER_ONLY'
    assert report['remote_header_inspections'][0]['bytes_downloaded']==8192
    assert report['remote_header_inspections'][0]['hash_verification_status']=='FULL_FILE_HASH_NOT_COMPUTED'
    assert report['summary']['intake_counts']=={'locally_inventoried_files':0,'remote_files_selected':1,'remotely_inspected_files':1,'skipped_files':1}
    assert report['coverage']['static_analysis']=='PARTIAL'
    assert report['coverage']['behavioral_analysis']=='NOT_RUN'
    assert 'remote_safetensors_header' in report['summary']['selected_scanners']
    assert 'scan_model_files' not in report['summary']['selected_scanners']
    assert any(e['tool']=='scan_remote_safetensors_header' for e in report['agent_events'])
    assert not [event for event in report['agent_events'] if event['status']=='RUNNING']
    planning=next(event for event in report['agent_events'] if event['phase']=='AGENT_PLANNING')
    invoked=next(event for event in report['agent_events'] if event['phase']=='TOOL_INVOKED')
    assert planning['status']=='COMPLETE'
    assert invoked['status']=='COMPLETE'
    shutil.rmtree(main.ROOT/scan_id,ignore_errors=True)
