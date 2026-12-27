import asyncio, json
from pathlib import Path
import httpx
import pytest
from app import huggingface as hf

def test_repo_path_and_redirect_validation():
    assert hf.safe_repo_id('https://huggingface.co/org/model/')=='org/model'
    with pytest.raises(ValueError): hf.safe_repo_id('https://huggingface.co.evil/org/model')
    with pytest.raises(hf.IngestionError): hf._safe_relative('../escape.safetensors')
    with pytest.raises(hf.IngestionError): hf._validate_url('https://127.0.0.1/file')

def test_stream_revalidates_allowed_redirect_and_bounds_download(tmp_path,monkeypatch):
    async def no_dns(_): return None
    monkeypatch.setattr(hf,'_assert_public_host',no_dns)
    calls=[]
    def handler(req):
        calls.append(req.url.host)
        if len(calls)==1: return httpx.Response(302,headers={'location':'https://cdn-lfs.huggingface.co/object'})
        return httpx.Response(200,headers={'content-length':'4'},content=b'data')
    async def run():
        dest=tmp_path/'model.safetensors'
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler),follow_redirects=False) as client:
            size=await hf._stream(client,'https://huggingface.co/org/model/resolve/abc/model.safetensors',4,dest)
        assert size==4 and dest.read_bytes()==b'data'
    asyncio.run(run())
    assert calls==['huggingface.co','cdn-lfs.huggingface.co']

def test_stream_rejects_private_redirect(tmp_path,monkeypatch):
    async def no_dns(_): return None
    monkeypatch.setattr(hf,'_assert_public_host',no_dns)
    def handler(req): return httpx.Response(302,headers={'location':'http://127.0.0.1/private'})
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler),follow_redirects=False) as client:
            with pytest.raises(hf.IngestionError): await hf._stream(client,'https://huggingface.co/org/model/file',1024,tmp_path/'x')
    asyncio.run(run())

def test_repository_ingestion_pins_revision_and_reports_skips(tmp_path,monkeypatch):
    async def no_dns(_): return None
    monkeypatch.setattr(hf,'_assert_public_host',no_dns)
    responses=[]
    def handler(req):
        path=req.url.path
        if path=='/api/models/org/model':
            return httpx.Response(200,json={'modelId':'org/model','sha':'deadbeef1234','siblings':[
                {'rfilename':'config.json','size':22},
                {'rfilename':'weights.safetensors','size':4},
                {'rfilename':'code.onnx','size':10}]})
        if path.endswith('/config.json'): return httpx.Response(200,content=b'{"model_type":"tiny"}')
        if path.endswith('/weights.safetensors') and req.url.host=='huggingface.co':
            return httpx.Response(302,headers={'location':'https://cdn-lfs.huggingface.co/weight'})
        if req.url.host=='cdn-lfs.huggingface.co': return httpx.Response(200,content=b'bad!')
        return httpx.Response(404)
    real_client=httpx.AsyncClient
    monkeypatch.setattr(hf.httpx,'AsyncClient',lambda **kwargs:real_client(transport=httpx.MockTransport(handler),**kwargs))
    async def run():
        return await hf.ingest_repository('org/model',['weights.safetensors','code.onnx'],100,tmp_path)
    model=asyncio.run(run())
    assert model['revision']=='deadbeef1234'
    assert model['selected_files'][0]['name']=='weights.safetensors'
    assert model['skipped_files'][0]['reason']=='unsupported weight extension'
    assert (tmp_path/'config.json').exists()


def test_large_selected_safetensors_skips_full_download_and_registers_remote_candidate(tmp_path,monkeypatch):
    async def no_dns(_): return None
    monkeypatch.setattr(hf,'_assert_public_host',no_dns)
    monkeypatch.setenv('WG_HF_MAX_DOWNLOAD_BYTES',str(50*1024*1024))
    requests=[]
    def handler(req):
        requests.append(req.url.path)
        if req.url.path=='/api/models/org/model':
            return httpx.Response(200,json={'modelId':'org/model','sha':'deadbeef1234','siblings':[{'rfilename':'snapref_moss_v4_fp8.safetensors','size':740043664}]})
        return httpx.Response(404)
    real_client=httpx.AsyncClient
    monkeypatch.setattr(hf.httpx,'AsyncClient',lambda **kwargs:real_client(transport=httpx.MockTransport(handler),**kwargs))
    model=asyncio.run(hf.ingest_repository('org/model',['snapref_moss_v4_fp8.safetensors'],0,tmp_path))
    assert model['selected_files']==[]
    assert model['remote_header_candidates']==[{'repository_id':'org/model','pinned_commit':'deadbeef1234','file_path':'snapref_moss_v4_fp8.safetensors','remote_file_size':740043664}]
    assert model['skipped_files'][0]['reason']=='aggregate full-download limit exceeded'
    assert not any('/resolve/' in path for path in requests)
    assert 50*1024*1024==52428800
