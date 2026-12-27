import asyncio, json, os, re, shutil, uuid, importlib.util, hashlib, hmac, time, threading, base64, secrets
from pathlib import Path
from datetime import datetime, timezone
from fastapi import FastAPI, UploadFile, File, HTTPException, BackgroundTasks, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, JSONResponse
from fastapi.staticfiles import StaticFiles
import httpx
from .schemas import ScanReport
from .scanners import inventory_directory
from .agent import run_graph, classify, provider_health
from .behavioral import run_synthetic_fixture
from .huggingface import ingest_repository, safe_repo_id, IngestionError

ROOT=Path(os.getenv("WG_DATA_DIR", Path(__file__).resolve().parents[1]/"data")).resolve(); ROOT.mkdir(parents=True,exist_ok=True)
MAX_UPLOAD=int(os.getenv("WG_MAX_UPLOAD_BYTES", 100*1024*1024))
app=FastAPI(title="WeightGuard API",version="0.1.0",description="Explainable, bounded static security assessment for model artifacts.")
def _cors_origins(): return [x.strip() for x in os.getenv("WG_CORS_ORIGINS","http://localhost:5173").split(",") if x.strip()]
app.add_middleware(CORSMiddleware,allow_origins=_cors_origins(),allow_credentials=True,allow_methods=["GET","POST"],allow_headers=["Content-Type","X-API-Key","X-WG-CSRF"])
_rate_buckets={}; _rate_lock=threading.Lock()

def _api_keys(): return [x.strip() for x in os.getenv("WG_API_KEYS","").split(",") if x.strip()]
def _owner_for_key(key): return hashlib.sha256(key.encode()).hexdigest()
def _web_users():
    try: users=json.loads(os.getenv("WG_WEB_USERS","{}"))
    except json.JSONDecodeError: return {}
    return users if isinstance(users,dict) else {}
def _session_secret(): return os.getenv("WG_SESSION_SECRET","")
def _verify_password(password,encoded):
    try:
        scheme,n,r,p,salt_hex,digest_hex=encoded.split("$")
        if scheme!="scrypt": return False
        expected=bytes.fromhex(digest_hex); actual=hashlib.scrypt(password.encode(),salt=bytes.fromhex(salt_hex),n=int(n),r=int(r),p=int(p),dklen=len(expected))
        return hmac.compare_digest(actual,expected)
    except (ValueError,TypeError,AttributeError): return False
def _issue_session(username):
    payload=json.dumps({"u":username,"exp":int(time.time())+int(os.getenv("WG_SESSION_TTL_SECONDS","43200")),"jti":secrets.token_urlsafe(18)},separators=(",",":"))
    encoded=base64.urlsafe_b64encode(payload.encode()).rstrip(b"=").decode()
    sig=hmac.new(_session_secret().encode(),encoded.encode(),hashlib.sha256).hexdigest()
    token=encoded+"."+sig
    csrf=hmac.new(_session_secret().encode(),("csrf:"+encoded).encode(),hashlib.sha256).hexdigest()
    return token,csrf
def _session_user(token):
    if not token or not _session_secret(): return None
    try:
        encoded,sig=token.split(".",1); expected=hmac.new(_session_secret().encode(),encoded.encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig,expected): return None
        payload=json.loads(base64.urlsafe_b64decode(encoded+"="*(-len(encoded)%4)))
        if int(payload.get("exp",0))<int(time.time()) or payload.get("u") not in _web_users(): return None
        return payload["u"],hmac.new(_session_secret().encode(),("csrf:"+encoded).encode(),hashlib.sha256).hexdigest()
    except (ValueError,KeyError,TypeError,json.JSONDecodeError): return None

@app.middleware("http")
async def auth_and_rate_limit(request,call_next):
    if not request.url.path.startswith("/api/v1/"): return await call_next(request)
    if request.method=="OPTIONS": return await call_next(request)
    host=request.client.host if request.client else "unknown"; now=time.monotonic()
    bucket_type="login" if request.method=="POST" and request.url.path=="/api/v1/auth/login" else "scan-write" if request.method=="POST" and "/scans" in request.url.path else "general"
    bucket_key=host+":"+bucket_type
    limit=8 if bucket_type in ("login","scan-write") else 120
    with _rate_lock:
        start,count=_rate_buckets.get(bucket_key,(now,0))
        if now-start>=60: start,count=now,0
        count+=1; _rate_buckets[bucket_key]=(start,count)
        if count>limit: return JSONResponse({"detail":"Rate limit exceeded"},status_code=429)
        if len(_rate_buckets)>10000:
            for key,(ts,_) in list(_rate_buckets.items()):
                if now-ts>120: _rate_buckets.pop(key,None)
    keys=_api_keys()
    path=request.url.path
    public=path in ("/api/v1/health","/api/v1/capabilities","/api/v1/auth/login")
    origin=request.headers.get("origin")
    if path=="/api/v1/auth/login" and origin and origin not in _cors_origins(): return JSONResponse({"detail":"Origin not allowed"},status_code=403)
    if public: request.state.owner="public"
    else:
        candidate=request.headers.get("x-api-key","")
        matched=next((k for k in keys if hmac.compare_digest(candidate,k)),None) if candidate else None
        session=_session_user(request.cookies.get("wg_session",""))
        if matched: request.state.owner=_owner_for_key(matched)
        elif session:
            username,csrf=session; request.state.owner=hashlib.sha256(("web:"+username).encode()).hexdigest()
            request.state.web_username=username; request.state.csrf=csrf
            if request.method in ("POST","PUT","PATCH","DELETE"):
                origin=request.headers.get("origin")
                if origin and origin not in _cors_origins(): return JSONResponse({"detail":"Origin not allowed"},status_code=403)
                if not hmac.compare_digest(request.headers.get("x-wg-csrf",""),csrf): return JSONResponse({"detail":"CSRF token required"},status_code=403)
        elif _web_users() or keys: return JSONResponse({"detail":"Authentication required"},status_code=401)
        elif os.getenv("WG_ENV","").lower()=="production": return JSONResponse({"detail":"Production authentication is not configured"},status_code=503)
        else: request.state.owner="local-development"
    return await call_next(request)

def save_owner(scan_id,owner): write_status(ROOT/scan_id/"access.json",{"owner":owner})
def check_owner(scan_id,owner):
    if not re.fullmatch(r"[0-9a-f-]{36}",scan_id): raise HTTPException(404,"Scan not found")
    access=ROOT/scan_id/"access.json"
    if not access.exists():
        if owner=="local-development": return
        raise HTTPException(404,"Scan not found")
    try: stored=json.loads(access.read_text(encoding="utf-8")).get("owner","")
    except (OSError,json.JSONDecodeError): raise HTTPException(404,"Scan not found")
    if not hmac.compare_digest(stored,owner): raise HTTPException(404,"Scan not found")

@app.middleware("http")
async def upload_content_length_guard(request, call_next):
    if request.method=="POST" and request.url.path.startswith("/api/v1/"):
        raw=request.headers.get("content-length")
        cap=MAX_UPLOAD+1024*1024 if request.url.path=="/api/v1/scans/upload" else 1024*1024
        if raw and raw.isdigit() and int(raw)>cap: return Response("Request body exceeds configured limit",status_code=413)
    return await call_next(request)

def write_status(path,payload):
    tmp=path.with_suffix(".tmp"); tmp.write_text(json.dumps(payload),encoding="utf-8"); os.replace(tmp,path)

def save_report(report):
    (ROOT/report.scan_id).mkdir(parents=True,exist_ok=True)
    p=ROOT/report.scan_id/"report.json"; tmp=p.with_suffix(".tmp")
    tmp.write_text(report.model_dump_json(indent=2),encoding="utf-8"); os.replace(tmp,p)
def load_report(scan_id):
    if not re.fullmatch(r"[0-9a-f-]{36}",scan_id): raise HTTPException(404,"Scan not found")
    p=ROOT/scan_id/"report.json"
    if not p.exists(): raise HTTPException(404,"Scan not found")
    return ScanReport.model_validate_json(p.read_text(encoding="utf-8"))
def execute(scan_id,model,folder):
    status_path=ROOT/scan_id/"status.json"
    status_path.parent.mkdir(parents=True,exist_ok=True)
    write_status(status_path,{"scan_id":scan_id,"status":"RUNNING"})
    inventory=[]
    remote_results=[]
    agent_state={"scan_id":scan_id,"model":model,"root":str(folder),"progress_path":str(status_path),"findings":[],"inventory":inventory,"errors":[]}
    try:
        inventory=inventory_directory(Path(folder))
        agent_state["inventory"]=inventory
        agent_state=run_graph(agent_state)
        events=agent_state["events"]
        findings=agent_state.get("findings",[])
        local_scanned="scan_model_files" in agent_state.get("executed_tools",[])
        remote_results=agent_state.get("remote_header_inspections",[])
        remote_candidates=model.get("remote_header_candidates",[])
        intake_counts={"locally_inventoried_files":len(inventory),"remote_files_selected":len(remote_candidates),"remotely_inspected_files":sum(1 for item in remote_results if item.status=="COMPLETE"),"skipped_files":len(model.get("skipped_files",[]))}
        scan_coverage="PARTIAL" if agent_state.get("errors") or any(f.category=="inspection_limit" for f in findings) or remote_results else "COMPLETE" if local_scanned else "NOT_RUN"
        privacy_coverage=scan_coverage if local_scanned else "NOT_RUN"
        mode=agent_state.get("mode","RULES_BASED")
        limitations=["A low observed risk is not a safety guarantee.","Behavioral inference is not run without an isolated runner.","Malware scanning is unavailable unless ClamAV is configured."]
        for inspection in remote_results:
            for limitation in inspection.coverage_limitations:
                if limitation not in limitations: limitations.append(limitation)
        report=ScanReport(scan_id=scan_id,model={**model,"files":inventory},summary={"risk_level":classify(findings),"finding_count":len(findings),"agent_mode":mode,"provider":agent_state.get("provider","none"),"provider_model":agent_state.get("provider_model",""),"selected_scanners":agent_state.get("selected_scanners",[]),"tool_errors":agent_state.get("errors",[]),"warnings":agent_state.get("warnings",[]),"intake_counts":intake_counts},coverage={"static_analysis":scan_coverage,"behavioral_analysis":"NOT_RUN","privacy_analysis":privacy_coverage,"malware_scan":"UNAVAILABLE"},findings=findings,recommendations=list(dict.fromkeys(f.recommendation for f in findings)),agent_events=events,limitations=limitations,remote_header_inspections=remote_results)
    except Exception as e:
        events=agent_state.get("events",[])
        for event in events:
            if event.get("status")=="RUNNING": event["status"]="ERROR"; event["completed_at"]=datetime.now(timezone.utc).isoformat()
        intake_counts={"locally_inventoried_files":len(inventory),"remote_files_selected":len(model.get("remote_header_candidates",[])),"remotely_inspected_files":sum(1 for item in remote_results if item.status=="COMPLETE"),"skipped_files":len(model.get("skipped_files",[]))}
        report=ScanReport(scan_id=scan_id,model={**model,"files":inventory},summary={"risk_level":"INCONCLUSIVE","finding_count":0,"error":type(e).__name__,"intake_counts":intake_counts},coverage={"static_analysis":"PARTIAL","behavioral_analysis":"NOT_RUN","privacy_analysis":"NOT_RUN","malware_scan":"UNAVAILABLE"},agent_events=events,remote_header_inspections=remote_results,limitations=["Scan failed; no safety conclusion can be drawn."])
    try:
        save_report(report); write_status(status_path,{"scan_id":scan_id,"status":"COMPLETE"})
    finally:
        if Path(folder).resolve().is_relative_to((ROOT/"uploads").resolve()): shutil.rmtree(folder,ignore_errors=True)

def start_scan(folder,model):
    scan_id=str(uuid.uuid4()); execute(scan_id,model,folder); return scan_id

async def execute_huggingface(scan_id,repository,selected_files,max_bytes):
    folder=ROOT/"uploads"/scan_id; folder.mkdir(parents=True,exist_ok=False)
    status_path=ROOT/scan_id/"status.json"
    def progress(phase,detail): write_status(status_path,{"scan_id":scan_id,"status":"RUNNING","phase":phase,"detail":detail})
    try:
        model=await ingest_repository(repository,selected_files,max_bytes,folder,progress)
        await asyncio.to_thread(execute,scan_id,model,str(folder))
    except (IngestionError,httpx.HTTPError,ValueError,json.JSONDecodeError) as e:
        report=ScanReport(scan_id=scan_id,model={"repository":repository,"selected_files":selected_files},summary={"risk_level":"INCONCLUSIVE","finding_count":0,"ingestion_error":str(e)[:240]},coverage={"static_analysis":"NOT_RUN","behavioral_analysis":"NOT_RUN","privacy_analysis":"NOT_RUN","malware_scan":"UNAVAILABLE"},limitations=["Repository intake failed; no security conclusion can be drawn."])
        save_report(report); write_status(status_path,{"scan_id":scan_id,"status":"COMPLETE","phase":"INGESTION_FAILED"})
    finally:
        shutil.rmtree(folder,ignore_errors=True)

@app.get("/api/v1/health")
def health(): return {"status":"ok","version":app.version}
@app.post("/api/v1/auth/login")
async def login(request:Request):
    if not _web_users() or not _session_secret(): raise HTTPException(503,"Browser session authentication is not configured")
    try: body=await request.json()
    except (ValueError,TypeError): raise HTTPException(400,"Invalid login request")
    username=body.get("username","") if isinstance(body,dict) else ""
    password=body.get("password","") if isinstance(body,dict) else ""
    if not isinstance(username,str) or not isinstance(password,str) or len(username)>128 or len(password)>1024: raise HTTPException(401,"Invalid credentials")
    encoded=_web_users().get(username)
    if not isinstance(encoded,str) or not _verify_password(password,encoded):
        # Keep the response and password work similar when the user is absent.
        _verify_password(password,"scrypt$16384$8$1$0000000000000000$"+"00"*32)
        raise HTTPException(401,"Invalid credentials")
    token,csrf=_issue_session(username)
    secure=os.getenv("WG_COOKIE_SECURE","true" if os.getenv("WG_ENV","").lower()=="production" else "false").lower()=="true"
    same_site=os.getenv("WG_COOKIE_SAMESITE","none" if secure else "lax").lower()
    if same_site not in ("lax","strict","none"): same_site="lax"
    response=JSONResponse({"username":username,"csrf_token":csrf})
    response.set_cookie("wg_session",token,max_age=int(os.getenv("WG_SESSION_TTL_SECONDS","43200")),httponly=True,secure=secure,samesite=same_site,path="/api/v1")
    return response
@app.post("/api/v1/auth/logout")
def logout():
    response=JSONResponse({"status":"logged_out"})
    response.delete_cookie("wg_session",path="/api/v1",httponly=True,secure=os.getenv("WG_COOKIE_SECURE","true" if os.getenv("WG_ENV","").lower()=="production" else "false").lower()=="true",samesite=os.getenv("WG_COOKIE_SAMESITE","lax"))
    return response
@app.get("/api/v1/auth/session")
def session_info(request:Request):
    if not getattr(request.state,"web_username",None): raise HTTPException(401,"No browser session")
    return {"username":request.state.web_username,"csrf_token":request.state.csrf}
@app.get("/api/v1/capabilities")
def capabilities(): return {"static_scanners":["pickle-opcode","safetensors-header","safetensors-remote-range-header","config-analysis","code-analysis","archive-inspector","custom-privacy-regex"],"remote_safetensors":{"analysis_type":"REMOTE_HEADER_ONLY","maximum_header_bytes":int(os.getenv("WG_REMOTE_HEADER_MAX_BYTES","16777216")),"full_download_limit_bytes":int(os.getenv("WG_HF_MAX_DOWNLOAD_BYTES","52428800")),"payload_downloaded":False},"presidio":"ENABLED" if importlib.util.find_spec("presidio_analyzer") and os.getenv("WG_PRESIDIO_ENABLED","").lower()=="true" else "OPTIONAL_DISABLED_OR_NOT_INSTALLED","behavioral_analysis":"NOT_CONFIGURED","malware_scan":"UNAVAILABLE","agent_provider":os.getenv("WG_LLM_PROVIDER") or "rules-based","langgraph":"active if installed; deterministic orchestration fallback otherwise"}
@app.get("/api/v1/providers/health")
def llm_provider_health(): return provider_health()
@app.post("/api/v1/scans")
async def scan_path(background:BackgroundTasks, body:dict, request:Request):
    if body.get("repository"):
        return await huggingface(body,background,request)
    raise HTTPException(400,"Provide repository ID or upload files at /api/v1/scans/upload")
@app.post("/api/v1/scans/upload")
async def upload(background:BackgroundTasks, request:Request, files:list[UploadFile]=File(...)):
    if not files or len(files)>100: raise HTTPException(400,"Upload 1 to 100 files")
    folder=ROOT/"uploads"/str(uuid.uuid4()); folder.mkdir(parents=True,exist_ok=False); total=0
    try:
        for up in files:
            name=Path(up.filename or "file").name
            if name in ("", ".", "..") or "\x00" in name: raise HTTPException(400,"Invalid file name")
            dest=(folder/name).resolve()
            if not dest.is_relative_to(folder.resolve()): raise HTTPException(400,"Invalid file path")
            if dest.exists(): raise HTTPException(400,"Duplicate upload file names are not allowed")
            with dest.open("wb") as out:
                while True:
                    block=await up.read(1024*1024)
                    if not block: break
                    total+=len(block)
                    if total>MAX_UPLOAD: raise HTTPException(413,"Upload limit exceeded")
                    out.write(block)
        scan_id=str(uuid.uuid4()); (ROOT/scan_id).mkdir(parents=True,exist_ok=True); save_owner(scan_id,request.state.owner); write_status(ROOT/scan_id/"status.json",{"scan_id":scan_id,"status":"QUEUED"}); background.add_task(execute,scan_id,{"name":"Uploaded model files","repository":None,"revision":None},str(folder))
        return {"scan_id":scan_id,"status":"QUEUED"}
    except Exception:
        shutil.rmtree(folder,ignore_errors=True); raise
@app.post("/api/v1/scans/huggingface")
async def huggingface(body:dict, background:BackgroundTasks, request:Request):
    try: repo=safe_repo_id(str(body.get("repository","")))
    except ValueError as e: raise HTTPException(400,str(e))
    selected=body.get("download_files",[])
    if not isinstance(selected,list) or any(not isinstance(x,str) or len(x)>300 for x in selected): raise HTTPException(422,"download_files must be a list of repository file names")
    if len(selected)>8: raise HTTPException(422,"Select at most 8 weight files")
    try: max_bytes=int(body.get("max_download_bytes",0) or 0)
    except (ValueError,TypeError): raise HTTPException(422,"max_download_bytes must be an integer")
    if max_bytes<0: raise HTTPException(422,"max_download_bytes must not be negative")
    scan_id=str(uuid.uuid4()); (ROOT/scan_id).mkdir(parents=True,exist_ok=False); save_owner(scan_id,request.state.owner); write_status(ROOT/scan_id/"status.json",{"scan_id":scan_id,"status":"QUEUED"})
    background.add_task(execute_huggingface,scan_id,repo,list(dict.fromkeys(selected)),max_bytes)
    return {"scan_id":scan_id,"status":"QUEUED","metadata_only":not bool(selected),"selected_files":selected}
@app.get("/api/v1/scans")
def history(request:Request):
    reports=[]
    for p in ROOT.glob("*/report.json"):
        try:
            scan_id=p.parent.name; check_owner(scan_id,request.state.owner)
            r=ScanReport.model_validate_json(p.read_text(encoding="utf-8")); reports.append({"scan_id":r.scan_id,"created_at":r.created_at,"model":r.model,"summary":r.summary,"coverage":r.coverage})
        except Exception: continue
    return sorted(reports,key=lambda x:x["created_at"],reverse=True)
@app.get("/api/v1/scans/{scan_id}")
def scan_status(scan_id:str,request:Request):
    check_owner(scan_id,request.state.owner)
    try: return load_report(scan_id)
    except HTTPException:
        if not re.fullmatch(r"[0-9a-f-]{36}",scan_id): raise
        p=ROOT/scan_id/"status.json"
        if p.exists(): return json.loads(p.read_text(encoding="utf-8"))
        raise
@app.get("/api/v1/scans/{scan_id}/report")
def report(scan_id:str,request:Request): check_owner(scan_id,request.state.owner); return load_report(scan_id)
@app.get("/api/v1/scans/{scan_id}/report/download")
def download(scan_id:str,request:Request): check_owner(scan_id,request.state.owner); return Response(load_report(scan_id).model_dump_json(indent=2),media_type="application/json",headers={"Content-Disposition":f'attachment; filename="weightguard-{scan_id}.json"'})
@app.get("/api/v1/scans/{scan_id}/report/pdf")
def pdf(scan_id:str,request:Request):
    check_owner(scan_id,request.state.owner)
    load_report(scan_id)
    raise HTTPException(501,"PDF generation is not configured; download the versioned JSON report.")

@app.post("/api/v1/scans/{scan_id}/behavioral/synthetic")
def synthetic_behavioral_demo(scan_id:str,request:Request):
    check_owner(scan_id,request.state.owner)
    current=load_report(scan_id)
    result=run_synthetic_fixture()
    current.behavioral_demo=result.model_dump()
    current.agent_events.append({"at":datetime.now(timezone.utc).isoformat(),"phase":"SYNTHETIC_BEHAVIORAL_DEMO","status":result.status,"detail":"Controlled synthetic trigger fixture evaluated; the uploaded model was not loaded.","tool":"run_synthetic_fixture","scanner":"behavioral_scanner"})
    save_report(current)
    return current

STATIC=Path(__file__).resolve().parents[1]/"static"
if STATIC.exists():
    app.mount("/",StaticFiles(directory=STATIC,html=True),name="frontend")
