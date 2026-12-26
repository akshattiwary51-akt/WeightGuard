"""Bounded, commit-pinned Hugging Face metadata and selective artifact ingestion."""
import asyncio, ipaddress, json, os, socket, re
from pathlib import Path, PurePosixPath
from urllib.parse import urljoin, urlsplit, quote
import httpx

HF_HOSTS={"huggingface.co","cdn-lfs.huggingface.co","cas-bridge.xethub.hf.co","cdn-lfs-us-1.hf.co","cdn-lfs-eu-1.hf.co"}
SUPPORTED={".safetensors",".pkl",".pickle",".pt",".pth",".bin"}
MAX_METADATA=10*1024*1024
MAX_CONFIG=2*1024*1024
MAX_FILES=8

class IngestionError(Exception): pass

def _remote_size(item):
    size=item.get("size")
    if not isinstance(size,int):
        lfs=item.get("lfs")
        size=lfs.get("size") if isinstance(lfs,dict) else None
    return size if isinstance(size,int) and size>=0 else None

def safe_repo_id(value: str) -> str:
    repo=value.strip().removeprefix("https://huggingface.co/").strip("/")
    if "://" in repo or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repo) or repo.split("/",1)[0].replace(".","").isdigit():
        raise ValueError("Use an owner/model Hugging Face ID or official URL")
    return repo

def _safe_relative(name: str) -> Path:
    normalized=name.replace("\\","/"); parts=PurePosixPath(normalized)
    if parts.is_absolute() or ".." in parts.parts or not parts.parts or ":" in parts.parts[0]: raise IngestionError("Repository file path is unsafe")
    return Path(*parts.parts)

def _validate_url(url: str):
    parsed=urlsplit(url)
    if parsed.scheme!="https" or parsed.hostname not in HF_HOSTS or parsed.username or parsed.password or parsed.port not in (None,443):
        raise IngestionError("Redirect target is outside the Hugging Face host allow-list")

async def _assert_public_host(host: str):
    loop=asyncio.get_running_loop()
    try: rows=await loop.getaddrinfo(host,443,type=socket.SOCK_STREAM)
    except OSError as e: raise IngestionError("Could not verify remote host DNS") from e
    addresses={row[4][0] for row in rows}
    if not addresses or any(not ipaddress.ip_address(addr).is_global for addr in addresses):
        raise IngestionError("Remote host resolved to a non-public address")

async def _stream(client, url, limit, dest=None, progress=None):
    current=url
    for _ in range(4):
        _validate_url(current); await _assert_public_host(urlsplit(current).hostname)
        async with client.stream("GET",current) as response:
            if response.status_code in (301,302,303,307,308):
                location=response.headers.get("location")
                if not location: raise IngestionError("Redirect has no destination")
                current=urljoin(current,location); continue
            if response.status_code!=200: raise IngestionError(f"Remote file request returned HTTP {response.status_code}")
            length=response.headers.get("content-length")
            if length and length.isdigit() and int(length)>limit: raise IngestionError("Remote response exceeds configured size limit")
            tmp=dest.with_suffix(dest.suffix+".part") if dest else None
            out=None
            if tmp: tmp.parent.mkdir(parents=True,exist_ok=True); out=tmp.open("wb")
            chunks=[]; total=0
            try:
                async for block in response.aiter_bytes():
                    total+=len(block)
                    if total>limit: raise IngestionError("Remote response exceeds configured size limit")
                    if out is not None: out.write(block)
                    else: chunks.append(block)
                    if progress: progress(total)
                if tmp:
                    out.close(); os.replace(tmp,dest); return total
                return b"".join(chunks)
            except Exception:
                if tmp:
                    if out: out.close()
                    try: tmp.unlink()
                    except OSError: pass
                raise
    raise IngestionError("Too many remote redirects")

async def _head_size(client,url):
    current=url
    for _ in range(4):
        _validate_url(current); await _assert_public_host(urlsplit(current).hostname)
        async with client.stream("HEAD",current) as response:
            if response.status_code in (301,302,303,307,308):
                location=response.headers.get("location")
                if not location: raise IngestionError("Size-probe redirect has no destination")
                current=urljoin(current,location); continue
            if response.status_code!=200: raise IngestionError(f"Remote size probe returned HTTP {response.status_code}")
            value=response.headers.get("content-length")
            if not value or not value.isdigit(): raise IngestionError("Remote file size is unavailable")
            return int(value)
    raise IngestionError("Too many size-probe redirects")

async def ingest_repository(repository: str, selected_files: list[str], max_bytes: int, folder: Path, status_callback=None):
    repo=safe_repo_id(repository)
    if len(selected_files)>MAX_FILES: raise IngestionError(f"Select at most {MAX_FILES} weight files")
    folder.mkdir(parents=True,exist_ok=True)
    model={"name":repo,"repository":repo,"revision":None,"metadata_only":not bool(selected_files),"selected_files":[],"skipped_files":[]}
    def progress(phase,detail):
        if status_callback: status_callback(phase,detail)
    async with httpx.AsyncClient(timeout=httpx.Timeout(20,connect=8),follow_redirects=False) as client:
        raw=await _stream(client,f"https://huggingface.co/api/models/{repo}",MAX_METADATA)
        data=json.loads(raw)
        if not isinstance(data,dict): raise IngestionError("Repository metadata is not an object")
        revision=data.get("sha")
        if not isinstance(revision,str) or not re.fullmatch(r"[0-9a-fA-F]{7,64}",revision): raise IngestionError("Repository metadata did not include a valid pinned commit")
        def file_url(name):
            encoded="/".join(quote(part,safe="") for part in name.split("/"))
            return f"https://huggingface.co/{repo}/resolve/{revision}/{encoded}"
        model.update({"name":data.get("modelId",repo),"revision":revision})
        siblings=data.get("siblings",[])
        if not isinstance(siblings,list): raise IngestionError("Repository file inventory is invalid")
        by_name={x.get("rfilename"):x for x in siblings if isinstance(x,dict) and isinstance(x.get("rfilename"),str)}
        model["file_listing"]=[{"name":n,"size":_remote_size(v)} for n,v in by_name.items()]
        # Config artifacts are fetched only when small and pinned to the metadata commit.
        for name,item in by_name.items():
            rel=Path(name).name
            size=_remote_size(item)
            if rel.lower() not in {"config.json","tokenizer_config.json","generation_config.json"}: continue
            if size is not None and size>MAX_CONFIG:
                model["skipped_files"].append({"name":name,"reason":"config exceeds 2 MiB limit"}); continue
            try: await _stream(client,file_url(name),MAX_CONFIG,folder/_safe_relative(name))
            except (IngestionError,httpx.HTTPError) as e: model["skipped_files"].append({"name":name,"reason":str(e)[:160]})
        configured_limit=int(os.getenv("WG_HF_MAX_DOWNLOAD_BYTES","536870912"))
        budget=min(max(0,int(max_bytes)) or configured_limit,configured_limit)
        selected_total=0
        for name in dict.fromkeys(selected_files):
            item=by_name.get(name)
            if not item: model["skipped_files"].append({"name":name,"reason":"not listed in repository revision"}); continue
            ext=Path(name).suffix.lower()
            if ext not in SUPPORTED: model["skipped_files"].append({"name":name,"reason":"unsupported weight extension"}); continue
            size=_remote_size(item)
            if size is None:
                try: size=await _head_size(client,file_url(name))
                except (IngestionError,httpx.HTTPError) as e: model["skipped_files"].append({"name":name,"reason":f"file size unavailable: {str(e)[:120]}"}); continue
            for listed in model["file_listing"]:
                if listed["name"]==name: listed["size"]=size; break
            if size>budget-selected_total: model["skipped_files"].append({"name":name,"reason":"aggregate download limit exceeded"}); continue
            dest=folder/_safe_relative(name)
            progress("DOWNLOADING",f"Downloading selected file {name} ({size} bytes max)")
            try:
                for attempt in range(2):
                    try:
                        actual=await _stream(client,file_url(name),size,dest,(lambda got,n=name,s=size: progress("DOWNLOADING",f"{n}: {got}/{s} bytes")))
                        if actual!=size:
                            dest.unlink(missing_ok=True)
                            raise IngestionError("Downloaded size did not match pinned repository metadata")
                        break
                    except httpx.HTTPError:
                        if attempt: raise
                        progress("DOWNLOAD_RETRY",f"Retrying interrupted download for {name} once")
                selected_total+=actual; model["selected_files"].append({"name":name,"size":actual,"revision":revision})
            except (IngestionError,httpx.HTTPError) as e:
                model["skipped_files"].append({"name":name,"reason":str(e)[:160]})
                try: dest.unlink(missing_ok=True)
                except OSError: pass
    model["downloaded_bytes"]=selected_total
    model["metadata_only"]=not bool(model["selected_files"])
    progress("INGESTION_COMPLETE",f"Downloaded {len(model['selected_files'])} selected file(s); skipped {len(model['skipped_files'])}.")
    return model
