import json
from pathlib import Path
from app.agent import run_graph, classify
from app.scanners import inventory_directory
from app.behavioral import run_behavioral_tests

def test_full_agent_scenario_and_explicit_coverage(tmp_path):
    (tmp_path/'model.safetensors').write_bytes(b'bad')
    (tmp_path/'config.json').write_text('{ broken someone@example.test',encoding='utf8')
    (tmp_path/'custom.py').write_text('import subprocess\nsubprocess.run([])',encoding='utf8')
    (tmp_path/'weights.onnx').write_bytes(b'fixture')
    inventory=inventory_directory(tmp_path)
    state=run_graph({'scan_id':'e2e','model':{'name':'fixture'},'root':str(tmp_path),'inventory':inventory})
    categories={f.category for f in state['findings']}
    assert {'malformed_safetensors','invalid_configuration','sensitive_data','suspicious_code','unsupported_format'}<=categories
    assert state['mode'] in ('RULES_BASED','LLM_ASSISTED')
    assert 'scan_model_files' in state['executed_tools']
    assert any(e['status']=='NOT_RUN' for e in state['events'] if e['phase']=='REAL_BEHAVIORAL_ANALYSIS')
    assert not [e for e in state['events'] if e['status']=='RUNNING']
    assert next(e for e in state['events'] if e['phase']=='AGENT_PLANNING')['status']=='COMPLETE'
    assert next(e for e in state['events'] if e['phase']=='TOOL_INVOKED')['status']=='COMPLETE'
    assert classify(state['findings'])=='HIGH RISK'

def test_behavioral_runner_absent_is_not_run():
    result=run_behavioral_tests('fixture')
    assert result.status=='NOT_RUN' and result.analysis_type=='REAL_MODEL'


def test_synthetic_fixture_measures_trigger_without_claiming_real_model():
    from app.behavioral import run_synthetic_fixture
    result=run_synthetic_fixture(trials=10)
    assert result.status=='COMPLETED'
    assert result.analysis_type=='SYNTHETIC_FIXTURE'
    assert result.anomaly_detected and result.verification=='CONTROLLED_FIXTURE_VERIFIED'
    assert result.baseline_trials==result.trigger_trials==10
    assert result.anomaly_score>=0.60 and result.baseline_consistency==1.0
    assert not result.control_anomaly_detected
    assert any('does not establish' in x for x in result.limitations)


def test_synthetic_fixture_bounds_trials_and_timeout():
    import time, pytest
    from app.behavioral import run_synthetic_fixture
    with pytest.raises(ValueError): run_synthetic_fixture(trials=21)
    class Slow:
        def generate(self,prompt,timeout_seconds):
            time.sleep(0.02)
            return 'response'
    result=run_synthetic_fixture(trials=1,timeout_seconds=0.01,adapter=Slow())
    assert result.status=='PARTIAL' and result.verification=='INCONCLUSIVE'


def test_remote_header_candidate_is_selected_and_executed_by_agent(monkeypatch):
    import asyncio
    import app.agent as agent
    from app.schemas import RemoteHeaderInspection,RemoteTensor
    candidate={'repository_id':'owner/model','pinned_commit':'deadbeef','file_path':'large.safetensors','remote_file_size':740043664}
    async def fake_inspect(repo,commit,path,size):
        return RemoteHeaderInspection(status='COMPLETE',repository_id=repo,pinned_commit=commit,file_path=path,remote_file_size=size,bytes_downloaded=108,header_validation_status='VALID',tensor_count=1,data_types=['F32'],tensor_inventory=[RemoteTensor(name='w',shape=[2],dtype='F32',data_offsets=[0,8])])
    monkeypatch.setattr(agent,'inspect_remote_safetensors_header',fake_inspect)
    state=agent._planner({'scan_id':'remote','model':{'repository':'owner/model','remote_header_candidates':[candidate]},'root':'.','inventory':[]})
    assert 'remote_safetensors_header' in state['selected_scanners']
    assert state['plan']==['scan_remote_safetensors_header']
    state=agent._tool_scan(state)
    assert state['remote_header_inspections'][0].analysis_type=='REMOTE_HEADER_ONLY'
    assert state['remote_header_inspections'][0].bytes_downloaded==108
    assert any(e['scanner']=='remote_safetensors_header' and e['status']=='COMPLETE' for e in state['events'])
