import json
from pathlib import Path
import tempfile

from nextrace.analysis.csp_dom_auditor import audit_csp_policy
from nextrace.analysis.iac_auditor import audit_iac_files
from nextrace.analysis.oauth_logic_auditor import audit_oauth_and_business_logic_har
from nextrace.analysis.sast_analyzer import analyze_source_sast
from nextrace.domain.models import Program
from nextrace.storage.database import Database
from nextrace.storage.migrations import MigrationRunner
from nextrace.storage.repositories import EvidenceRepository, FindingRepository, ProgramRepository


def test_offline_sast_detects_critical_and_high_sinks():
    with tempfile.TemporaryDirectory() as tmpdir:
        db = Database(Path(tmpdir) / "sast.db")
        try:
            MigrationRunner(db, Path(__file__).resolve().parent.parent / "migrations").run_pending_migrations()
            prog = ProgramRepository(db).create(Program(name="SAST Target"))
            finding_repo = FindingRepository(db)
            ev_repo = EvidenceRepository(db)

            sample_py = """
import os, pickle, subprocess, yaml, hashlib
def bad(user_id, cmd, blob, tmpl):
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
    subprocess.run(cmd, shell=True)
    pickle.loads(blob)
    render_template_string(tmpl)
    requests.get("https://example.com", verify=False)
    hashlib.md5(b"pw")
"""
            sample_ts = """
export function BadView({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
"""
            res = analyze_source_sast(
                [
                    {"name": "app.py", "content": sample_py},
                    {"name": "View.tsx", "content": sample_ts},
                ],
                program_id=prog.id,
                finding_repo=finding_repo,
                evidence_repo=ev_repo,
                create_candidates=True,
            )
            cwes = {i["cwe"] for i in res["issues"]}
            assert "CWE-89" in cwes
            assert "CWE-78" in cwes
            assert "CWE-502" in cwes
            assert "CWE-1336" in cwes
            assert "CWE-79" in cwes
            assert "CWE-295" in cwes
            assert "CWE-327" in cwes
            assert res["created_candidate_findings"] >= 7
        finally:
            db.close()


def test_offline_iac_container_auditor_flags_escapes_and_secrets():
    dockerfile = """
FROM python:latest
ENV API_SECRET_KEY=super_secret_baked
RUN curl -sSL https://example.invalid/install.sh | bash
CMD ["python", "app.py"]
"""
    k8s = """
apiVersion: v1
kind: Pod
spec:
  hostNetwork: true
  containers:
    - name: app
      securityContext:
        privileged: true
        allowPrivilegeEscalation: true
        capabilities:
          add: ["SYS_ADMIN"]
      volumeMounts:
        - mountPath: /var/run/docker.sock
"""
    res = audit_iac_files([
        {"name": "Dockerfile", "content": dockerfile},
        {"name": "pod.yaml", "content": k8s},
    ])
    rules = {i["rule_id"] for i in res["issues"]}
    assert "dockerfile_runs_as_root" in rules
    assert "dockerfile_secret_env_arg" in rules
    assert "dockerfile_curl_pipe_shell" in rules
    assert "unpinned_latest_image" in rules
    assert "docker_socket_mount" in rules
    assert "container_privileged_mode" in rules
    assert "host_namespace_sharing" in rules
    assert "dangerous_linux_capabilities" in rules
    assert res["critical_high_count"] >= 6


def test_oauth_business_logic_and_deep_csp_auditors():
    har = json.dumps({
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://auth.example.com/oauth2/authorize?client_id=abc&response_type=token&redirect_uri=http://app.example.com/cb",
                        "headers": [{"name": "Referer", "value": "https://app.example.com/page?access_token=leak123"}],
                    },
                    "response": {"status": 302, "headers": []},
                },
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.com/v1/wallet/transfer",
                        "headers": [{"name": "Cookie", "value": "session=abc"}],
                    },
                    "response": {"status": 200, "headers": []},
                },
            ]
        }
    })
    oauth_res = audit_oauth_and_business_logic_har(har)
    kinds = {i["kind"] for i in oauth_res["issues"]}
    assert "oauth_implicit_flow" in kinds
    assert "oauth_missing_state" in kinds
    assert "oauth_http_redirect_uri" in kinds
    assert "token_leaked_in_referer" in kinds
    assert "race_condition_surface" in kinds
    assert "missing_csrf_header_cookie_auth" in kinds

    csp_res = audit_csp_policy("default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.jsdelivr.net *")
    csp_kinds = {i["kind"] for i in csp_res["issues"]}
    assert "csp_unsafe_inline" in csp_kinds
    assert "csp_unsafe_eval" in csp_kinds
    assert "csp_wildcard_script_src" in csp_kinds
    assert "csp_jsonp_cdn_bypass_surface" in csp_kinds
    assert "csp_missing_object_src_none" in csp_kinds
    assert "csp_missing_frame_ancestors" in csp_kinds
