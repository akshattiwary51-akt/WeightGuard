"""Download one small public test-model shard and generate its actual scan report."""
import asyncio, os, sys, tempfile, uuid
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"backend"))
repo="hf-internal-testing/tiny-random-bert"
with tempfile.TemporaryDirectory(prefix="weightguard-hf-model-") as model_dir, tempfile.TemporaryDirectory(prefix="weightguard-hf-data-") as data_dir:
    os.environ["WG_DATA_DIR"]=data_dir
    from app.huggingface import ingest_repository
    from app.main import execute, load_report
    folder=Path(model_dir)
    model=asyncio.run(ingest_repository(repo,["model.safetensors"],20*1024*1024,folder))
    if not model["selected_files"]: raise RuntimeError(f"No supported test weights downloaded: {model['skipped_files']}")
    model["source_kind"]="public_huggingface_test_model"
    model["synthetic_weights"]="repository uses a tiny randomly initialized test model"
    scan_id=str(uuid.uuid4())
    execute(scan_id,model,str(folder))
    out=Path(__file__).resolve().parent/"reports"/"real-hf-tiny-random-bert.json"
    out.write_text(load_report(scan_id).model_dump_json(indent=2),encoding="utf-8")
print("Generated report for a real public Hugging Face test-repository download.")
