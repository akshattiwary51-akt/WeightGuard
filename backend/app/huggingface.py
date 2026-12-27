"""Bounded, commit-pinned Hugging Face metadata and selective artifact ingestion."""
import asyncio, ipaddress, json, os, socket, re
from pathlib import Path, PurePosixPath
from urllib.parse import urljoin, urlsplit, quote
import httpx
from .schemas import RemoteHeaderInspection, RemoteTensor

HF_HOSTS={"huggingface.co","cdn-lfs.huggingface.co","cas-bridge.xethub.hf.co","cdn-lfs-us-1.hf.co","cdn-lfs-eu-1.hf.co","us.aws.cdn.hf.co","eu.aws.cdn.hf.co"}
HF_BASE_URL="https://huggingface.co"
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

class _RangeFailure(Exception):
    def __init__(self,status,message,downloaded=0,retryable=False):
        super().__init__(message); self.status=status; self.downloaded=downloaded; self.retryable=retryable

class _DuplicateJSONKey(ValueError): pass

def _unique_json_object(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise _DuplicateJSONKey(f"duplicate JSON key: {str(key)[:80]}")
        result[key]=value
    return result

def _header_limit():
    try: return max(2,min(int(os.getenv("WG_REMOTE_HEADER_MAX_BYTES","16777216")),64*1024*1024))
    except ValueError: return 16*1024*1024

async def _fetch_range_once(client,url,start,end,remote_size):
    current=url
    for _ in range(4):
        try:
            _validate_url(current); await _assert_public_host(urlsplit(current).hostname)
            async with client.stream("GET",current,headers={"Range":f"bytes={start}-{end}","Accept-Encoding":"identity"}) as response:
                if response.status_code in (301,302,303,307,308):
                    location=response.headers.get("location")
                    if not location: raise _RangeFailure("ERROR","Range redirect has no destination")
                    current=urljoin(current,location); continue
                if response.status_code==200:
                    # Do not read this body: a range-ignorant server might stream the entire model.
                    raise _RangeFailure("UNSUPPORTED","Server ignored Range and returned HTTP 200")
                if response.status_code in (404,410): raise _RangeFailure("SKIPPED",f"Remote file returned HTTP {response.status_code}")
                if response.status_code>=500: raise _RangeFailure("ERROR",f"Range request returned HTTP {response.status_code}",retryable=True)
                if response.status_code!=206: raise _RangeFailure("UNSUPPORTED",f"Range request returned HTTP {response.status_code}")
                content_encoding=response.headers.get("content-encoding","identity").lower()
                if content_encoding not in ("","identity"): raise _RangeFailure("UNSUPPORTED","Encoded range responses are not accepted")
                content_range=response.headers.get("content-range","")
                match=re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)",content_range.strip())
                if not match or tuple(map(int,match.groups()))!=(start,end,remote_size):
                    raise _RangeFailure("ERROR","Content-Range did not match the pinned file size and requested byte interval")
                expected=end-start+1
                length=response.headers.get("content-length")
                if length and length.isdigit() and int(length)>expected: raise _RangeFailure("UNSUPPORTED","Range response declared more bytes than requested")
                if length and length.isdigit() and int(length)!=expected: raise _RangeFailure("ERROR","Range response length did not match Content-Range")
                output=bytearray()
                try:
                    async for block in response.aiter_raw():
                        if len(output)+len(block)>expected: raise _RangeFailure("UNSUPPORTED","Range response exceeded the requested byte count",len(output)+len(block))
                        output.extend(block)
                except _RangeFailure: raise
                except httpx.HTTPError as exc: raise _RangeFailure("ERROR",f"Range response interrupted: {type(exc).__name__}",len(output),True) from exc
                if len(output)!=expected: raise _RangeFailure("ERROR","Range response ended before the requested bytes arrived",len(output),True)
                return bytes(output),len(output)
        except _RangeFailure: raise
        except httpx.TimeoutException as exc: raise _RangeFailure("TIMEOUT","Remote range request timed out",retryable=True) from exc
        except httpx.HTTPError as exc: raise _RangeFailure("ERROR",f"Remote range request failed: {type(exc).__name__}",retryable=True) from exc
        except IngestionError as exc: raise _RangeFailure("UNSUPPORTED",str(exc)) from exc
    raise _RangeFailure("ERROR","Too many range redirects")

async def _fetch_range(client,url,start,end,remote_size):
    downloaded=0
    for attempt in range(2):
        try:
            content,received=await _fetch_range_once(client,url,start,end,remote_size)
            return content,downloaded+received
        except _RangeFailure as exc:
            downloaded+=exc.downloaded
            if exc.retryable and attempt==0: continue
            raise _RangeFailure(exc.status,str(exc),downloaded,False) from exc
    raise _RangeFailure("ERROR","Range retries exhausted",downloaded)

def _validate_remote_header(raw,remote_size):
    header=json.loads(raw,object_pairs_hook=_unique_json_object)
    if not isinstance(header,dict): raise ValueError("SafeTensors header must be a JSON object")
    payload_size=remote_size-8-len(raw)
    if payload_size<0: raise ValueError("Header extends beyond the advertised file size")
    metadata=header.get("__metadata__",{})
    if not isinstance(metadata,dict) or any(not isinstance(k,str) or not isinstance(v,str) for k,v in metadata.items()):
        raise ValueError("SafeTensors metadata must contain string keys and values")
    dtype_bytes={"BOOL":1,"U8":1,"I8":1,"F8_E4M3":1,"F8_E5M2":1,"F8_E4M3FN":1,"U16":2,"I16":2,"F16":2,"BF16":2,"U32":4,"I32":4,"F32":4,"U64":8,"I64":8,"F64":8}
    tensors=[]; ranges=[]; dtypes=set(); max_dimension=2**31-1; max_elements=2**63-1
    for name,spec in header.items():
        if name=="__metadata__": continue
        if not isinstance(name,str) or not name or len(name)>1024: raise ValueError("Tensor name is empty, invalid, or too long")
        if not isinstance(spec,dict): raise ValueError(f"Tensor metadata is not an object for {name[:80]}")
        dtype=spec.get("dtype"); shape=spec.get("shape"); offsets=spec.get("data_offsets")
        if not isinstance(dtype,str) or dtype not in dtype_bytes: raise ValueError(f"Unsupported tensor dtype for {name[:80]}")
        if not isinstance(shape,list) or len(shape)>64 or any(type(dim) is not int or dim<0 or dim>max_dimension for dim in shape):
            raise ValueError(f"Tensor shape is invalid or unreasonable for {name[:80]}")
        elements=1
        for dim in shape:
            elements*=dim
            if elements>max_elements: raise ValueError(f"Tensor shape product is unreasonable for {name[:80]}")
        if not isinstance(offsets,list) or len(offsets)!=2 or any(type(x) is not int for x in offsets):
            raise ValueError(f"Tensor offsets are invalid for {name[:80]}")
        begin,finish=offsets
        if begin<0 or finish<begin or finish>payload_size: raise ValueError(f"Tensor offsets exceed payload bounds for {name[:80]}")
        if finish-begin!=elements*dtype_bytes[dtype]: raise ValueError(f"Tensor byte length does not match shape and dtype for {name[:80]}")
        if finish>begin: ranges.append((begin,finish,name))
        tensors.append(RemoteTensor(name=name,shape=shape,dtype=dtype,data_offsets=offsets)); dtypes.add(dtype)
    ranges.sort()
    for left,right in zip(ranges,ranges[1:]):
        if right[0]<left[1]: raise ValueError(f"Overlapping tensor data ranges: {left[2][:80]} and {right[2][:80]}")
    return tensors,sorted(dtypes)

async def inspect_remote_safetensors_header(repository,revision,file_path,remote_size):
    """Read only the prefix and SafeTensors JSON header from an allow-listed pinned URL."""
    repo=safe_repo_id(repository); rel=_safe_relative(file_path).as_posix()
    if Path(rel).suffix.lower()!=".safetensors": raise IngestionError("Remote header-only inspection supports SafeTensors files only")
    if not isinstance(revision,str) or not re.fullmatch(r"[0-9a-fA-F]{7,64}",revision): raise IngestionError("Remote inspection requires a valid pinned commit")
    if type(remote_size) is not int or remote_size<8: raise IngestionError("Remote file size is invalid")
    result=RemoteHeaderInspection(status="ERROR",repository_id=repo,pinned_commit=revision,file_path=rel,remote_file_size=remote_size,bytes_downloaded=0,header_validation_status="NOT_RUN",coverage_limitations=["Only the SafeTensors prefix and JSON header are inspected; tensor payload bytes are not downloaded or validated.","A complete file SHA-256 is not computed from a partial response."])
    encoded="/".join(quote(part,safe="") for part in rel.split("/"))
    url=f"{HF_BASE_URL}/{repo}/resolve/{revision}/{encoded}"
    try: timeout=max(0.1,min(float(os.getenv("WG_REMOTE_RANGE_TIMEOUT_SECONDS","15")),30.0))
    except ValueError: timeout=15.0
    limit=_header_limit()
    downloaded=0
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(timeout,connect=min(5.0,timeout)),follow_redirects=False) as client:
            prefix,received=await _fetch_range(client,url,0,7,remote_size); downloaded+=received
            header_length=int.from_bytes(prefix,"little")
            if header_length<2 or header_length>limit or header_length>remote_size-8:
                raise _RangeFailure("MALFORMED",f"SafeTensors header length {header_length} is outside the allowed bounds")
            header,received=await _fetch_range(client,url,8,7+header_length,remote_size); downloaded+=received
        tensors,dtypes=_validate_remote_header(header,remote_size)
        result.status="COMPLETE"; result.header_validation_status="VALID"; result.tensor_count=len(tensors); result.data_types=dtypes
        result.tensor_inventory=tensors[:5000]; result.tensor_inventory_truncated=len(tensors)>5000
        if result.tensor_inventory_truncated: result.coverage_limitations.append("Tensor inventory is capped at 5,000 entries; total tensor count and data types were validated from the complete header.")
    except _RangeFailure as exc:
        result.status=exc.status; result.bytes_downloaded=downloaded+exc.downloaded; result.header_validation_status="UNSUPPORTED" if exc.status=="UNSUPPORTED" else "TIMEOUT" if exc.status=="TIMEOUT" else "INVALID" if exc.status=="MALFORMED" else "NOT_RUN"
        result.structural_anomalies=[str(exc)[:240]]
    except (json.JSONDecodeError,_DuplicateJSONKey,ValueError,UnicodeDecodeError,RecursionError,TypeError) as exc:
        result.status="MALFORMED"; result.header_validation_status="INVALID"; result.bytes_downloaded=downloaded; result.structural_anomalies=[str(exc)[:240]]
    except httpx.TimeoutException as exc:
        result.status="TIMEOUT"; result.header_validation_status="TIMEOUT"; result.bytes_downloaded=downloaded; result.structural_anomalies=[f"Remote range timed out: {type(exc).__name__}"]
    except (httpx.HTTPError,IngestionError) as exc:
        result.status="ERROR"; result.header_validation_status="NOT_RUN"; result.bytes_downloaded=downloaded; result.structural_anomalies=[str(exc)[:240]]
    else: result.bytes_downloaded=downloaded
    return result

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
    model={"name":repo,"repository":repo,"revision":None,"metadata_only":not bool(selected_files),"selected_files":[],"skipped_files":[],"remote_header_candidates":[]}
    def progress(phase,detail):
        if status_callback: status_callback(phase,detail)
    async with httpx.AsyncClient(timeout=httpx.Timeout(20,connect=8),follow_redirects=False) as client:
        # Ask the Hub API for blob metadata so large selected files can be
        # classified without issuing a HEAD request that follows a download URL.
        raw=await _stream(client,f"https://huggingface.co/api/models/{repo}?blobs=true",MAX_METADATA)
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
        configured_limit=int(os.getenv("WG_HF_MAX_DOWNLOAD_BYTES","52428800"))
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
            if size>budget-selected_total:
                model["skipped_files"].append({"name":name,"reason":"aggregate full-download limit exceeded"})
                if ext==".safetensors" and size>budget:
                    model["remote_header_candidates"].append({"repository_id":repo,"pinned_commit":revision,"file_path":name,"remote_file_size":size})
                continue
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
