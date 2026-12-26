"""Static scanners; all inspection is bounded and never deserializes untrusted data."""
import hashlib
import json
import pickletools
import re
import zipfile
from pathlib import Path, PurePosixPath
from .schemas import Finding
from .privacy import detect_sensitive

MAX_FILE = 100 * 1024 * 1024
MAX_TEXT = 2 * 1024 * 1024
SUSPICIOUS = ("os.system", "subprocess", "eval", "exec", "builtins.__import__", "torch.storage._load_from_bytes")

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""): h.update(block)
    return h.hexdigest()

def inventory_directory(root: Path):
    rows=[]
    for path in sorted(root.rglob("*")):
        if not path.is_file(): continue
        try:
            rel=path.relative_to(root).as_posix(); size=path.stat().st_size
            with path.open("rb") as f: head=f.read(8)
            signature=("zip" if head.startswith(b"PK\x03\x04") else "gzip" if head.startswith(b"\x1f\x8b") else "unknown")
            rows.append({"name":rel,"size":size,"sha256":sha256_file(path),"format":path.suffix.lower() or "unknown","signature":signature})
        except OSError: continue
    return rows

def _finding(category, severity, confidence, file, evidence, scanner, recommendation, explanation=None):
    return Finding(id="", category=category, severity=severity, confidence=confidence, file=file,
                   evidence=evidence[:500], explanation=explanation or evidence[:500], scanner=scanner,
                   recommendation=recommendation)

def inspect_file(path: Path, rel: str) -> tuple[list[Finding], dict]:
    findings=[]; size=path.stat().st_size; ext=path.suffix.lower()
    with path.open("rb") as f: signature=f.read(8)
    actual_sig="zip" if signature.startswith(b"PK\x03\x04") else "gzip" if signature.startswith(b"\x1f\x8b") else "unknown"
    meta={"name": rel, "size": size, "sha256": sha256_file(path), "format": ext or "unknown", "signature":actual_sig}
    if size > MAX_FILE and ext!=".safetensors":
        findings.append(_finding("oversized_file", "MEDIUM", "HIGH", rel, f"File is {size} bytes; inspection cap is {MAX_FILE}.", "static", "Inspect in a separately provisioned environment.")); return findings, meta
    if ext in (".pkl", ".pickle", ".pt", ".pth", ".bin"):
        meta["serialization"]="pickle-capable or ambiguous"
        try:
            with path.open("rb") as f:
                ops=list(pickletools.genops(f.read(MAX_FILE+1)))
            suspicious=[]
            for op,arg,pos in ops:
                if op.name in ("GLOBAL", "STACK_GLOBAL", "REDUCE", "BUILD"):
                    val=str(arg)
                    if any(s.lower() in val.lower() for s in SUSPICIOUS): suspicious.append(f"{op.name} at offset {pos}: {val}")
            findings.append(_finding("unsafe_serialization", "HIGH" if suspicious else "MEDIUM", "HIGH", rel,
                "; ".join(suspicious[:5]) if suspicious else "Pickle-capable serialization detected; contents inspected as opcodes only.", "pickle-opcode", "Do not deserialize this file with pickle or unrestricted torch.load."))
        except Exception as e:
            findings.append(_finding("malformed_serialization", "HIGH", "MEDIUM", rel, f"Opcode parsing failed: {type(e).__name__}", "pickle-opcode", "Treat as untrusted; inspect with an isolated analysis tool."))
    elif ext == ".safetensors":
        try:
            with path.open("rb") as f:
                raw=f.read(8)
                if len(raw)!=8: raise ValueError("missing 8-byte header length")
                n=int.from_bytes(raw,"little")
                if n<2 or n>min(size-8, 16*1024*1024): raise ValueError("header length outside file bounds")
                header=json.loads(f.read(n))
                for name, spec in header.items():
                    if name=="__metadata__": continue
                    a,b=spec["data_offsets"]
                    if not (0<=a<=b<=size-8-n): raise ValueError(f"tensor offsets invalid for {name}")
                meta["tensor_count"]=sum(k!="__metadata__" for k in header)
                meta["tensor_names"]=[k for k in header if k!="__metadata__"][:50]
        except Exception as e:
            findings.append(_finding("malformed_safetensors", "HIGH", "HIGH", rel, f"SafeTensors header validation failed: {str(e)[:160]}", "safetensors-header", "Do not load this file; obtain a verified copy."))
    elif ext in (".json", ".md", ".txt", ".py", ".yaml", ".yml") and size>MAX_TEXT:
        findings.append(_finding("inspection_limit", "INFO", "HIGH", rel, f"Text inspection skipped above the {MAX_TEXT}-byte text limit.", "static", "Split or inspect the text artifact in a separately provisioned environment."))
    elif ext in (".json", ".md", ".txt", ".py", ".yaml", ".yml") and size<=MAX_TEXT:
        data=path.read_text("utf-8",errors="replace")
        if ext==".json":
            try:
                obj=json.loads(data)
                if isinstance(obj,dict) and obj.get("auto_map"):
                    findings.append(_finding("remote_code_reference", "MEDIUM", "HIGH", rel, "Configuration contains auto_map entries.", "config-analysis", "Keep trust_remote_code disabled and review referenced code."))
            except json.JSONDecodeError:
                findings.append(_finding("invalid_configuration", "MEDIUM", "HIGH", rel, "JSON configuration is malformed.", "config-analysis", "Validate the configuration before use."))
        if ext==".py":
            hits=[x for x in ("subprocess", "os.system", "eval(", "exec(", "socket.", "requests.") if x in data]
            if hits: findings.append(_finding("suspicious_code", "HIGH", "MEDIUM", rel, "Suspicious code indicators: " + ", ".join(hits), "code-analysis", "Review source manually; never execute repository code automatically."))
        # Report only the kind of data, never the matched value.
        for label,severity,confidence,scanner in detect_sensitive(data):
            findings.append(_finding("sensitive_data", severity, confidence, rel, f"Potential {label} pattern found in file content; value redacted.", scanner, "Remove or redact sensitive content and verify its source.",f"A {label} recognizer matched in {rel}; no matched value is retained."))
    elif ext not in (".safetensors", ".pkl", ".pickle", ".pt", ".pth", ".bin", ".zip", ".whl", ".json", ".md", ".txt", ".py", ".yaml", ".yml"):
        findings.append(_finding("unsupported_format", "INFO", "HIGH", rel, f"No dedicated parser is configured for extension {ext or '(none)'}.", "format-detection", "Use a supported artifact or inspect this file with a format-specific tool."))
    if ext in (".zip", ".whl") and actual_sig!="zip":
        findings.append(_finding("format_signature_mismatch", "MEDIUM", "HIGH", rel, "File extension indicates an archive but its signature does not.", "signature-check", "Treat as an invalid or mislabeled archive."))
    if ext in (".zip", ".whl"):
        try:
            with zipfile.ZipFile(path) as z:
                total_uncompressed=0
                if len(z.infolist())>10000: findings.append(_finding("archive_expansion_risk", "HIGH", "HIGH", rel, "Archive contains an excessive number of entries.", "archive-inspector", "Do not extract without strict resource limits."))
                for info in z.infolist():
                    total_uncompressed+=info.file_size
                    normalized=info.filename.replace("\\","/"); p=PurePosixPath(normalized)
                    if p.is_absolute() or ".." in p.parts or normalized.startswith("/") or re.match(r"^[A-Za-z]:",normalized):
                        findings.append(_finding("archive_path_traversal", "HIGH", "HIGH", rel, "Archive contains a path escaping its extraction root.", "archive-inspector", "Do not extract this archive.")); break
                    if info.file_size > MAX_FILE or info.file_size > 100*max(info.compress_size,1):
                        findings.append(_finding("archive_expansion_risk", "HIGH", "MEDIUM", rel, "Archive contains an oversized or highly compressed member.", "archive-inspector", "Do not extract without strict resource limits.")); break
                    if (info.external_attr>>16)&0o170000==0o120000:
                        findings.append(_finding("archive_symlink", "HIGH", "HIGH", rel, "Archive contains a symbolic link; archives are not extracted.", "archive-inspector", "Do not extract without reviewing link targets.")); break
                if total_uncompressed>MAX_FILE and not any(f.category=="archive_expansion_risk" for f in findings): findings.append(_finding("archive_expansion_risk", "HIGH", "HIGH", rel, "Archive total expanded size exceeds the inspection cap.", "archive-inspector", "Do not extract without strict resource limits."))
        except Exception:
            findings.append(_finding("malformed_archive", "MEDIUM", "HIGH", rel, "Archive could not be read safely.", "archive-inspector", "Treat as malformed and do not extract."))
    return findings,meta

def scan_directory(root: Path):
    all_findings=[]; inventory=[]
    for path in sorted(root.rglob("*")):
        if not path.is_file(): continue
        rel=path.relative_to(root).as_posix()
        if ".." in Path(rel).parts: continue
        try:
            findings,meta=inspect_file(path,rel); all_findings.extend(findings); inventory.append(meta)
        except OSError: continue
    for i,f in enumerate(all_findings,1): f.id=f"WG-{i:03d}"
    return all_findings,inventory
