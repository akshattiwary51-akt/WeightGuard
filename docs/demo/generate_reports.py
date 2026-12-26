"""Generate clearly synthetic fixtures and reports through WeightGuard's scan pipeline."""
import json, os, shutil, struct, sys, tempfile, uuid
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"backend"))
demo=Path(__file__).resolve().parent
fixtures=demo/"fixtures"
reports=demo/"reports"
fixtures.mkdir(parents=True,exist_ok=True); reports.mkdir(parents=True,exist_ok=True)

clean=fixtures/"clean"; suspicious=fixtures/"suspicious"; privacy=fixtures/"privacy"
for folder in (clean,suspicious,privacy): folder.mkdir(exist_ok=True)
header=json.dumps({"weight":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}).encode()
(clean/"clean.safetensors").write_bytes(struct.pack("<Q",len(header))+header+b"\0\0\0\0")
# Opcode fixture only. It is never deserialized or executed.
(suspicious/"suspicious.pkl").write_bytes(b"csubprocess\nPopen\n.")
(privacy/"pii-config.json").write_text(json.dumps({"contact":"demo@example.test","phone":"+91 9876543210","note":"synthetic only"}),encoding="utf-8")

data=tempfile.mkdtemp(prefix="weightguard-demo-"); os.environ["WG_DATA_DIR"]=data
from app.main import execute, load_report
try:
    for name,folder in (("clean",clean),("suspicious",suspicious),("privacy",privacy)):
        scan_id=str(uuid.uuid4())
        execute(scan_id,{"name":f"SYNTHETIC_{name.upper()}_FIXTURE","synthetic":True},str(folder))
        (reports/f"{name}.json").write_text(load_report(scan_id).model_dump_json(indent=2),encoding="utf-8")
finally:
    shutil.rmtree(data,ignore_errors=True)
print(f"Generated synthetic fixtures and reports under {demo}")
