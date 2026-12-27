import asyncio
import json
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest
import httpx
from app import huggingface as hf


def safe_fixture(header=None,payload=b'abcdefghijkl'):
    header=header or {
        'weight':{'dtype':'F32','shape':[2],'data_offsets':[0,8]},
        'scale':{'dtype':'F8_E4M3FN','shape':[4],'data_offsets':[8,12]},
        '__metadata__':{'format':'pt'},
    }
    encoded=json.dumps(header,separators=(',',':')).encode()
    return len(encoded).to_bytes(8,'little')+encoded+payload,encoded


@contextmanager
def range_server(data,mode='range'):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_GET(self):
            self.server.ranges.append(self.headers.get('Range'))
            if self.server.mode=='timeout':
                time.sleep(.15)
            if self.server.mode=='redirect':
                self.send_response(302); self.send_header('Location','https://not-allowlisted.example/model'); self.end_headers(); return
            if self.server.mode=='ignore-range':
                self.send_response(200); self.send_header('Content-Length',str(len(self.server.data))); self.end_headers(); return
            value=self.headers.get('Range','')
            if not value.startswith('bytes='):
                self.send_response(400); self.end_headers(); return
            start,end=map(int,value[6:].split('-',1))
            body=self.server.data[start:end+1]
            if self.server.mode=='oversized-header-response' and start==8:
                self.send_response(206); self.send_header('Content-Range',f'bytes {start}-{end}/{len(self.server.data)}'); self.send_header('Content-Length',str(len(body)+1)); self.end_headers(); return
            self.send_response(206); self.send_header('Content-Range',f'bytes {start}-{end}/{len(self.server.data)}'); self.send_header('Content-Length',str(len(body))); self.end_headers()
            try: self.wfile.write(body); self.server.bytes_sent+=len(body)
            except (BrokenPipeError,ConnectionResetError): pass
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    server.data=data; server.mode=mode; server.ranges=[]; server.bytes_sent=0
    thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    try: yield f'http://127.0.0.1:{server.server_port}/repo/model/resolve/deadbeef/model.safetensors',server
    finally: server.shutdown(); server.server_close(); thread.join(timeout=1)


def allow_local_test_host(monkeypatch):
    real_validate=hf._validate_url
    def validate(url):
        if urlsplit(url).hostname in ('127.0.0.1','localhost'): return
        return real_validate(url)
    async def public(_): return None
    monkeypatch.setattr(hf,'HF_BASE_URL','http://127.0.0.1')
    monkeypatch.setattr(hf,'_validate_url',validate)
    monkeypatch.setattr(hf,'_assert_public_host',public)


def test_remote_header_only_uses_two_exact_ranges_and_never_reads_payload(monkeypatch):
    data,header=safe_fixture(); allow_local_test_host(monkeypatch)
    with range_server(data) as (url,server):
        monkeypatch.setattr(hf,'HF_BASE_URL',f'http://127.0.0.1:{server.server_port}')
        result=asyncio.run(hf.inspect_remote_safetensors_header('owner/model','deadbeef','model.safetensors',len(data)))
    assert result.status=='COMPLETE' and result.header_validation_status=='VALID'
    assert result.analysis_type=='REMOTE_HEADER_ONLY'
    assert result.bytes_downloaded==8+len(header)
    assert result.tensor_count==2 and result.data_types==['F32','F8_E4M3FN']
    assert result.hash_verification_status=='FULL_FILE_HASH_NOT_COMPUTED'
    assert result.tensor_inventory[0].shape==[2]
    assert server.ranges==['bytes=0-7',f'bytes=8-{7+len(header)}']
    assert server.bytes_sent==result.bytes_downloaded < len(data)


def test_server_ignoring_range_is_unsupported_without_payload_download(monkeypatch):
    data,_=safe_fixture(); allow_local_test_host(monkeypatch)
    with range_server(data,'ignore-range') as (_url,server):
        monkeypatch.setattr(hf,'HF_BASE_URL',f'http://127.0.0.1:{server.server_port}')
        result=asyncio.run(hf.inspect_remote_safetensors_header('owner/model','deadbeef','model.safetensors',len(data)))
    assert result.status=='UNSUPPORTED'
    assert result.bytes_downloaded==0
    assert server.bytes_sent==0 and len(server.ranges)==1


def test_malformed_header_length_stops_after_prefix(monkeypatch):
    data,_=safe_fixture(); allow_local_test_host(monkeypatch)
    data=(16*1024*1024+1).to_bytes(8,'little')+data[8:]
    with range_server(data) as (_url,server):
        monkeypatch.setattr(hf,'HF_BASE_URL',f'http://127.0.0.1:{server.server_port}')
        monkeypatch.setenv('WG_REMOTE_HEADER_MAX_BYTES',str(16*1024*1024))
        result=asyncio.run(hf.inspect_remote_safetensors_header('owner/model','deadbeef','model.safetensors',len(data)))
    assert result.status=='MALFORMED' and result.header_validation_status=='INVALID'
    assert result.bytes_downloaded==8 and len(server.ranges)==1


@pytest.mark.parametrize('header,expected',[
    ({'bad':{'dtype':'F32','shape':[2],'data_offsets':[0,4]}},'byte length'),
    ({'one':{'dtype':'U8','shape':[4],'data_offsets':[0,4]},'two':{'dtype':'U8','shape':[4],'data_offsets':[2,6]}},'Overlapping'),
    ({'huge':{'dtype':'U8','shape':[2**31],'data_offsets':[0,2**31]}},'shape'),
])
def test_remote_header_rejects_invalid_offsets_overlap_and_dimensions(monkeypatch,header,expected):
    data,_=safe_fixture(header,payload=b'abcdefghijkl'); allow_local_test_host(monkeypatch)
    with range_server(data) as (_url,server):
        monkeypatch.setattr(hf,'HF_BASE_URL',f'http://127.0.0.1:{server.server_port}')
        result=asyncio.run(hf.inspect_remote_safetensors_header('owner/model','deadbeef','model.safetensors',len(data)))
    assert result.status=='MALFORMED'
    assert expected.lower() in result.structural_anomalies[0].lower()


def test_duplicate_tensor_names_rejected(monkeypatch):
    raw=b'{"x":{"dtype":"U8","shape":[1],"data_offsets":[0,1]},"x":{"dtype":"U8","shape":[1],"data_offsets":[1,2]}}'
    data=len(raw).to_bytes(8,'little')+raw+b'xx'; allow_local_test_host(monkeypatch)
    with range_server(data) as (_url,server):
        monkeypatch.setattr(hf,'HF_BASE_URL',f'http://127.0.0.1:{server.server_port}')
        result=asyncio.run(hf.inspect_remote_safetensors_header('owner/model','deadbeef','model.safetensors',len(data)))
    assert result.status=='MALFORMED' and 'duplicate JSON key' in result.structural_anomalies[0]


def test_non_allowlisted_redirect_rejected(monkeypatch):
    data,_=safe_fixture(); allow_local_test_host(monkeypatch)
    with range_server(data,'redirect') as (_url,server):
        monkeypatch.setattr(hf,'HF_BASE_URL',f'http://127.0.0.1:{server.server_port}')
        result=asyncio.run(hf.inspect_remote_safetensors_header('owner/model','deadbeef','model.safetensors',len(data)))
    assert result.status=='UNSUPPORTED' and result.bytes_downloaded==0
    assert len(server.ranges)==1


def test_range_timeout_is_explicit(monkeypatch):
    data,_=safe_fixture(); allow_local_test_host(monkeypatch)
    with range_server(data,'timeout') as (_url,server):
        monkeypatch.setattr(hf,'HF_BASE_URL',f'http://127.0.0.1:{server.server_port}')
        monkeypatch.setenv('WG_REMOTE_RANGE_TIMEOUT_SECONDS','0.02')
        result=asyncio.run(hf.inspect_remote_safetensors_header('owner/model','deadbeef','model.safetensors',len(data)))
    assert result.status=='TIMEOUT' and result.header_validation_status=='TIMEOUT'


def test_oversized_range_response_is_rejected_before_body(monkeypatch):
    data,_=safe_fixture(); allow_local_test_host(monkeypatch)
    with range_server(data,'oversized-header-response') as (_url,server):
        monkeypatch.setattr(hf,'HF_BASE_URL',f'http://127.0.0.1:{server.server_port}')
        result=asyncio.run(hf.inspect_remote_safetensors_header('owner/model','deadbeef','model.safetensors',len(data)))
    assert result.status=='UNSUPPORTED' and result.bytes_downloaded==8
    assert server.bytes_sent==8
