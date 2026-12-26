import json, pickle, zipfile
from pathlib import Path
from app.scanners import inspect_file
from app.agent import classify
from app.agent import _planner, _llm_plan
from app import privacy

def test_pickle_opcodes_are_inspected_without_loading(tmp_path):
    p=tmp_path/'x.pkl'; p.write_bytes(pickle.dumps({'safe':1}))
    findings,meta=inspect_file(p,'x.pkl')
    assert findings[0].category=='unsafe_serialization'
    assert meta['sha256']

def test_malformed_safetensors(tmp_path):
    p=tmp_path/'x.safetensors'; p.write_bytes(b'bad')
    findings,_=inspect_file(p,'x.safetensors')
    assert findings[0].category=='malformed_safetensors'

def test_invalid_config_and_redaction(tmp_path):
    p=tmp_path/'config.json'; p.write_text('{oops someone@example.com',encoding='utf8')
    fs,_=inspect_file(p,'config.json')
    assert {f.category for f in fs}=={'invalid_configuration','sensitive_data'}
    assert all('someone@example.com' not in f.evidence for f in fs)

def test_archive_traversal(tmp_path):
    p=tmp_path/'bad.zip'
    with zipfile.ZipFile(p,'w') as z: z.writestr('../escape.txt','x')
    fs,_=inspect_file(p,'bad.zip')
    assert fs[0].category=='archive_path_traversal'

def test_archive_windows_traversal_and_malformed_archive(tmp_path):
    p=tmp_path/'windows.zip'
    with zipfile.ZipFile(p,'w') as z: z.writestr('..\\escape.txt','x')
    fs,_=inspect_file(p,'windows.zip')
    assert fs[0].category=='archive_path_traversal'
    bad=tmp_path/'broken.zip'; bad.write_bytes(b'PK not a zip')
    fs,_=inspect_file(bad,'broken.zip')
    assert any(x.category=='malformed_archive' for x in fs)

def test_risk_does_not_average_away_high():
    class F: severity='HIGH'
    assert classify([F()])=='HIGH RISK'

def test_clean_safetensors_header(tmp_path):
    p=tmp_path/'clean.safetensors'; header=json.dumps({'weight':{'dtype':'F32','shape':[1],'data_offsets':[0,4]}}).encode()
    p.write_bytes(len(header).to_bytes(8,'little')+header+b'\0'*4)
    findings,meta=inspect_file(p,'clean.safetensors')
    assert findings==[] and meta['tensor_count']==1

def test_suspicious_code_and_unparseable_model_format(tmp_path):
    py=tmp_path/'custom.py'; py.write_text('import subprocess\nsubprocess.run([])',encoding='utf8')
    fs,_=inspect_file(py,'custom.py')
    assert any(x.category=='suspicious_code' for x in fs)
    other=tmp_path/'weights.onnx'; other.write_bytes(b'fixture')
    fs,_=inspect_file(other,'weights.onnx')
    assert fs[0].category=='unsupported_format' and fs[0].verification=='OBSERVED'

def test_sensitive_patterns_include_indian_and_secret_types(tmp_path):
    values='hello@example.test +91 9876543210 ABCDE1234F 2345 6789 0123 sk-'+'x'*25+' password=example-secret-123'
    p=tmp_path/'metadata.txt'; p.write_text(values,encoding='utf8')
    fs,_=inspect_file(p,'metadata.txt')
    evidence=' '.join(f.evidence+' '+f.explanation for f in fs)
    assert all(k in evidence for k in ('email','phone','pan_like','aadhaar_like','api_key_like','password_like'))
    assert 'example-secret-123' not in evidence and 'hello@example.test' not in evidence

def test_presidio_recognizer_adapter_is_redacted(monkeypatch):
    class Match:
        entity_type='WG_EMAIL'; score=.91
    class Engine:
        def analyze(self,**kwargs): return [Match()]
    monkeypatch.setenv('WG_PRESIDIO_ENABLED','true')
    monkeypatch.setattr(privacy,'_presidio_engine',lambda:Engine())
    matches=privacy.detect_sensitive('mail demo@example.org')
    assert ('email','HIGH','HIGH','presidio-pattern') in matches

def test_agent_plan_fallback_and_provider_unavailable(monkeypatch):
    monkeypatch.delenv('WG_LLM_PROVIDER',raising=False)
    assert _llm_plan([{'name':'model.safetensors','format':'.safetensors'}]) is None
    state={'scan_id':'x','model':{},'root':'.','inventory':[{'name':'model.safetensors','format':'.safetensors'}]}
    planned=_planner(state)
    assert planned['mode']=='RULES_BASED' and 'scan_model_files' in planned['plan']

def test_configured_but_unreachable_llm_uses_rules(monkeypatch):
    monkeypatch.setenv('WG_LLM_PROVIDER','openai')
    monkeypatch.setenv('WG_OPENAI_BASE_URL','http://127.0.0.1:1/v1')
    assert _llm_plan([{'name':'config.json','format':'.json'}]) is None

def test_archive_symlink_flagged(tmp_path):
    p=tmp_path/'link.zip'
    with zipfile.ZipFile(p,'w') as z:
        info=zipfile.ZipInfo('link'); info.create_system=3; info.external_attr=(0o120777<<16); z.writestr(info,'target')
    fs,_=inspect_file(p,'link.zip')
    assert any(f.category=='archive_symlink' for f in fs)


def test_structured_llm_plan_is_inventory_bound(monkeypatch):
    import app.agent as agent
    monkeypatch.setattr(agent,'_request_json',lambda prompt: ({'reason':'Inspect observed files.','selected_scanners':['static_scanner','safetensors_scanner'],'priority':'HIGH','additional_checks':[]},'openai','fixture-model'))
    result=agent._llm_plan([{'name':'weights.safetensors','format':'.safetensors'}],{'repository':'fixture'})
    assert result[0].selected_scanners==['static_scanner','safetensors_scanner']
    assert result[1:]==('openai','fixture-model')

def test_invalid_structured_llm_plan_is_rejected(monkeypatch):
    import app.agent as agent
    monkeypatch.setattr(agent,'_request_json',lambda prompt: ({'reason':'pick unsafe tool','selected_scanners':['arbitrary_shell'],'priority':'HIGH'},'openai','fixture-model'))
    assert agent._llm_plan([{'name':'config.json','format':'.json'}]) is None
