"""Windows-compatible local or deployed WeightGuard end-to-end smoke test."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from http.cookiejar import CookieJar

ROOT = Path(__file__).resolve().parents[1]

def password_hash(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${digest.hex()}"

def client():
    jar = CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

def call(opener, url, method="GET", payload=None, headers=None, raw=None, expected=(200,), timeout=15):
    data = raw
    request_headers = dict(headers or {})
    if payload is not None:
        data = json.dumps(payload).encode()
        request_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=request_headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as response:
            code, body = response.status, response.read()
    except urllib.error.HTTPError as e:
        code, body = e.code, e.read()
    if code not in expected:
        raise RuntimeError(f"{method} {url} returned {code}; expected {expected}: {body[:300]!r}")
    return code, body

def login(opener, base, username, password):
    _, body = call(opener, base+"/api/v1/auth/login", "POST", {"username":username,"password":password})
    data=json.loads(body)
    return {"X-WG-CSRF":data["csrf_token"]}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--base-url",default="http://127.0.0.1:8787",help="Use an existing backend URL; if unavailable, launch a local backend here")
    parser.add_argument("--frontend",action="store_true",help="Also launch Vite and check its HTTP response")
    parser.add_argument("--frontend-url",default="http://127.0.0.1:5173")
    parser.add_argument("--connect",action="store_true",help="Require an existing backend instead of starting one")
    args=parser.parse_args()
    base=args.base_url.rstrip("/")
    processes=[]
    temp=None
    launched=False
    username=os.getenv("WG_SMOKE_USERNAME")
    password=os.getenv("WG_SMOKE_PASSWORD")
    other_user=os.getenv("WG_SMOKE_OTHER_USERNAME")
    other_password=os.getenv("WG_SMOKE_OTHER_PASSWORD")
    try:
        try:
            call(urllib.request.build_opener(),base+"/api/v1/health")
        except Exception:
            if args.connect: raise RuntimeError("Backend was not reachable and --connect was specified")
            if os.getenv("WG_SMOKE_USERNAME") or os.getenv("WG_SMOKE_PASSWORD"):
                raise RuntimeError("For a local launch, omit WG_SMOKE_* variables; the script creates temporary test users")
            username="wg-smoke-"+secrets.token_hex(4); password="Local-Smoke-"+secrets.token_urlsafe(24)
            other_user=username+"-other"; other_password="Other-Smoke-"+secrets.token_urlsafe(24)
            secret=secrets.token_urlsafe(48)
            users={username:password_hash(password),other_user:password_hash(other_password)}
            temp=tempfile.TemporaryDirectory(prefix="weightguard-smoke-")
            env=os.environ.copy(); env.update({"WG_WEB_USERS":json.dumps(users),"WG_SESSION_SECRET":secret,"WG_COOKIE_SECURE":"false","WG_COOKIE_SAMESITE":"lax","WG_ENV":"development","WG_API_KEYS":"","WG_CORS_ORIGINS":args.frontend_url if args.frontend else "http://localhost:5173","WG_DATA_DIR":str(Path(temp.name)/"data"),"WG_LLM_PROVIDER":""})
            from urllib.parse import urlparse
            parsed=urlparse(base); port=parsed.port or 8000
            proc=subprocess.Popen([sys.executable,"-m","uvicorn","app.main:app","--host",parsed.hostname or "127.0.0.1","--port",str(port)],cwd=ROOT/"backend",env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            processes.append(proc); launched=True
            for _ in range(60):
                if proc.poll() is not None: raise RuntimeError("Local Uvicorn exited during startup")
                try: call(urllib.request.build_opener(),base+"/api/v1/health"); break
                except Exception: time.sleep(.25)
            else: raise RuntimeError("Local backend did not become healthy")
        if not username or not password:
            username=os.getenv("WG_SMOKE_USERNAME",""); password=os.getenv("WG_SMOKE_PASSWORD","")
        if not username or not password: raise RuntimeError("For a deployed service set WG_SMOKE_USERNAME and WG_SMOKE_PASSWORD")
        if not other_user or not other_password:
            if launched: raise RuntimeError("Internal error: second local user was not created")
            other_user=os.getenv("WG_SMOKE_OTHER_USERNAME",""); other_password=os.getenv("WG_SMOKE_OTHER_PASSWORD","")
        print("PASS health",json.loads(call(urllib.request.build_opener(),base+"/api/v1/health")[1])["status"])
        caps=json.loads(call(urllib.request.build_opener(),base+"/api/v1/capabilities")[1])
        if not caps.get("static_scanners"): raise RuntimeError("Capabilities did not list static scanners")
        print("PASS scanner capabilities")
        if args.frontend:
            try: call(urllib.request.build_opener(),args.frontend_url+"/")
            except Exception:
                if args.connect: raise RuntimeError("Frontend was not reachable and --connect was specified")
                if not (ROOT/"frontend"/"node_modules"/".bin"/"vite.cmd").exists():
                    raise RuntimeError("Vite dependencies are missing; run npm ci before --frontend")
                env=os.environ.copy(); env["VITE_API_BASE_URL"]=base
                proc=subprocess.Popen(["npm.cmd","run","dev","--","--host","127.0.0.1","--port","5173","--strictPort"],cwd=ROOT/"frontend",env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=getattr(subprocess,"CREATE_NEW_PROCESS_GROUP",0))
                processes.append(proc)
                for _ in range(60):
                    if proc.poll() is not None: raise RuntimeError("Vite exited during startup; check npm dependencies")
                    try: call(urllib.request.build_opener(),args.frontend_url+"/",timeout=1); break
                    except Exception: time.sleep(.25)
                else: raise RuntimeError("Vite did not become available")
            index_body=call(urllib.request.build_opener(),args.frontend_url+"/")[1].decode(errors="replace")
            if "/src/main.tsx" not in index_body: raise RuntimeError("Vite index did not reference the React entry module")
            app_module=call(urllib.request.build_opener(),args.frontend_url+"/src/App.tsx")[1].decode(errors="replace")
            for marker in ("Sign in","Scan history","Download JSON","Findings","behavioral/synthetic","Model intake counts","REMOTE_HEADER_ONLY","Download reduction","SYNTHETIC_BEHAVIORAL_TEST","REAL_MODEL_BEHAVIORAL_ANALYSIS"):
                if marker not in app_module: raise RuntimeError(f"Frontend app module missing expected feature marker: {marker}")
            print("PASS Vite frontend, React entry, auth/report UI modules")
        user_client=client(); csrf=login(user_client,base,username,password)
        print("PASS authenticated browser session")
        boundary="----WG"+secrets.token_hex(12)
        content=b'{"model_type":"smoke-test","description":"safe test configuration"}'
        raw=(f"--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"config.json\"\r\nContent-Type: application/json\r\n\r\n".encode()+content+f"\r\n--{boundary}--\r\n".encode())
        code,body=call(user_client,base+"/api/v1/scans/upload","POST",headers={**csrf,"Content-Type":f"multipart/form-data; boundary={boundary}"},raw=raw)
        scan_id=json.loads(body)["scan_id"]
        for _ in range(80):
            _,status_body=call(user_client,base+"/api/v1/scans/"+scan_id,headers=csrf)
            status=json.loads(status_body)
            if "summary" in status: break
            time.sleep(.25)
        else: raise RuntimeError("Scan did not complete before timeout")
        report=json.loads(call(user_client,base+"/api/v1/scans/"+scan_id+"/report",headers=csrf)[1])
        required={"schema_version","scan_id","summary","coverage","findings","agent_events"}
        if not required.issubset(report): raise RuntimeError("Report schema is missing required fields")
        if report["coverage"].get("static_analysis") not in ("COMPLETE","PARTIAL"): raise RuntimeError("Unexpected static coverage")
        print("PASS upload, scan completion, report schema and coverage",report["summary"].get("agent_mode"))
        history=json.loads(call(user_client,base+"/api/v1/scans",headers=csrf)[1])
        if not any(row.get("scan_id")==scan_id for row in history): raise RuntimeError("Scan was not visible in authenticated history")
        downloaded=call(user_client,base+f"/api/v1/scans/{scan_id}/report/download",headers=csrf)[1]
        if json.loads(downloaded).get("scan_id")!=scan_id: raise RuntimeError("Downloaded JSON report did not match the scan")
        print("PASS scan history and JSON download")
        if other_user and other_password:
            other=client(); other_csrf=login(other,base,other_user,other_password)
            call(other,base+"/api/v1/scans/"+scan_id,headers=other_csrf,expected=(404,))
        else:
            call(urllib.request.build_opener(),base+"/api/v1/scans/"+scan_id,expected=(401,))
        print("PASS unauthorized cross-user report access denied")
        _,body=call(user_client,base+f"/api/v1/scans/{scan_id}/behavioral/synthetic","POST",headers=csrf)
        final=json.loads(body)
        demo=final.get("behavioral_demo") or {}
        if demo.get("analysis_type")!="SYNTHETIC_FIXTURE" or not demo.get("anomaly_detected") or final["coverage"].get("behavioral_analysis")!="NOT_RUN":
            raise RuntimeError("Synthetic test result or real-model coverage label was invalid")
        print("PASS synthetic fixture",demo.get("verification"),"real-model coverage",final["coverage"]["behavioral_analysis"])
        call(user_client,base+"/api/v1/auth/logout","POST",headers=csrf)
        call(user_client,base+"/api/v1/auth/session",expected=(401,))
        print("PASS logout invalidated the browser session")
        print("SMOKE TEST PASSED")
    finally:
        for proc in reversed(processes):
            if proc.poll() is None:
                if os.name=="nt": subprocess.run(["taskkill","/PID",str(proc.pid),"/T","/F"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                else: proc.terminate()
        if temp: temp.cleanup()

if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("SMOKE TEST FAILED:",exc,file=sys.stderr)
        raise SystemExit(1)
