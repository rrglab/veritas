"""Fixed-target OpenShell readback witness; all effects are simulated."""
import copy
import json
import subprocess
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from veritas.witness import canonical
from veritas.openshell_witness import (
    OpenShellReadbackWitness, ReadbackError, ReadbackUnavailable,
    create_server, verify_observation,
)


SHA = 'a' * 64
PATH = '/sandbox/fixture-proof.json'
TARGET = 'openshell://fixture-worker-a/fixture-workspace/sandbox/fixture-proof.json'


def fixture(tmp_path, *, returned_sha=SHA, code=0, bad_stdout=None):
    requester=Ed25519PrivateKey.generate()
    signer=Ed25519PrivateKey.generate()
    sshkey=tmp_path/'readback_ssh';sshkey.write_text('fixture');sshkey.chmod(0o600)
    calls=[]
    def runner(cmd, **kwargs):
        calls.append((cmd,kwargs))
        return subprocess.CompletedProcess(cmd,code,bad_stdout if bad_stdout is not None else returned_sha+'  '+PATH+'\n','')
    witness=OpenShellReadbackWitness(
        witness_id='witness:fixture-worker-b:openshell',expected_target=TARGET,proof_path=PATH,
        ssh_user_host='fixture-user@192.0.2.10',ssh_private_key=str(sshkey),
        signing_key=signer,requester_public_key=requester.public_key(),
        sequence_file=str(tmp_path/'sequence'),runner=runner,clock=lambda:1000.0,
    )
    req={'action_ref':'action:1','permit_ref':'permit:1','target':TARGET,
         'expected_sha256':SHA,'issued_at':1000.0}
    def env(request=req):return {'request':request,'signature':requester.sign(canonical(request)).hex()}
    kwargs=dict(public_key=signer.public_key(),action_ref='action:1',permit_ref='permit:1',
                target=TARGET,expected_sha256=SHA,witness_id='witness:fixture-worker-b:openshell')
    return witness,req,env,calls,kwargs


def test_signed_request_produces_readback_and_verifiable_non_authority(tmp_path):
    w,r,env,calls,kwargs=fixture(tmp_path)
    result=w.observe(env())
    assert result['matches'] is True and result['authority_granted'] is False
    assert verify_observation(result,**kwargs)
    assert len(calls)==1 and calls[0][0][-1]=='veritas-openshell-readback'
    assert calls[0][0][0]=='/usr/bin/ssh'
    with pytest.raises(ReadbackError):
        verify_observation(result,**{**kwargs,'permit_ref':'different'})
    with pytest.raises(ReadbackError):
        verify_observation(result,**{**kwargs,'witness_id':'other'})
    with pytest.raises(ReadbackError):
        verify_observation(result,minimum_sequence=2,**kwargs)
    tampered=copy.deepcopy(result);tampered['observed_sha256']='b'*64
    with pytest.raises(ReadbackError,match='signature'):
        verify_observation(tampered,**kwargs)


def test_bad_signature_does_not_query_or_consume_sequence(tmp_path):
    w,r,env,calls,kwargs=fixture(tmp_path)
    with pytest.raises(PermissionError):
        w.observe({'request':r,'signature':'11'*64})
    assert calls==[] and not (tmp_path/'sequence').exists()
    forbidden={**r,'target':'openshell://wrong-target'}
    with pytest.raises(PermissionError):
        w.observe(env(forbidden))
    assert calls==[]
    stale={**r,'issued_at':1.0}
    with pytest.raises(PermissionError):w.observe(env(stale))
    assert calls==[]
    unexpected={**r,'command':'rm -rf /'}
    with pytest.raises(ReadbackError):w.observe(env(unexpected))
    assert calls==[]


def test_diverged_observation_is_signed_but_not_a_success(tmp_path):
    w,r,env,calls,kwargs=fixture(tmp_path,returned_sha='b'*64)
    result=w.observe(env())
    assert result['matches'] is False
    assert verify_observation(result,**kwargs) is False


@pytest.mark.parametrize('code,out',[(1,None),(0,'garbage'),(0,'a'*64+'  /etc/passwd\n'),(0,'a'*64+'  '+PATH+'\nEXTRA')])
def test_failed_readback_refuses_evidence(tmp_path,code,out):
    w,r,env,calls,kwargs=fixture(tmp_path,code=code,bad_stdout=out)
    with pytest.raises(ReadbackUnavailable):w.observe(env())
    assert not (tmp_path/'sequence').exists()


def test_live_server_invalid_request_403_and_authorized_200(tmp_path):
    import threading
    w,r,env,calls,kwargs=fixture(tmp_path)
    server=create_server(w,'127.0.0.1',0)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        def post(body):
            req=Request(f'http://127.0.0.1:{server.server_port}/v1/observe-openshell',
                        data=json.dumps(body).encode(),method='POST',headers={'Content-Type':'application/json'})
            try:
                with urlopen(req,timeout=3) as resp:return resp.status,json.load(resp)
            except HTTPError as e:return e.code,json.loads(e.read())
        assert post({'request':r,'signature':'00'*64})[0]==403
        status,obs=post(env())
        assert status==200 and verify_observation(obs,**kwargs)
    finally:
        server.shutdown();server.server_close()
