from __future__ import annotations

import io
import json
import tarfile

import httpx
import pytest
import yaml

from mdcsec.common.crypto import SigningKey
from mdcsec.patch import LLMPatchProposer, OpenAICompatibleProvider, PatchWorkflow, lint, parse, remediate
from mdcsec.patch.dockerfile import suggest_base_fix
from mdcsec.patch.llm import extract_dockerfile, validate
from mdcsec.policy import SeccompLearner, build_bundle, extract_bundle, render_all, verify_bundle
from mdcsec.policy.seccomp import FORBIDDEN_SYSCALLS, allowed_syscalls, profile_for

from conftest import HF_TOKEN


# ------------------------------------------------------------------- policies
def test_render_all_produces_valid_documents():
    files = render_all(["ai-train", "ai-serve"], cosign_public_key="-----BEGIN PUBLIC KEY-----\nX\n-----END PUBLIC KEY-----")
    assert {"networkpolicy/ai-train.yaml", "networkpolicy/ai-serve.yaml", "gatekeeper/mdcsec-gatekeeper.yaml",
            "seccomp/mdcsec/inference.json"} <= set(files)
    kinds = set()
    for name, data in files.items():
        if name.endswith(".yaml"):
            for doc in yaml.safe_load_all(data):
                kinds.add(doc["kind"])
                assert doc["metadata"]["name"]
        else:
            json.loads(data)
    assert {"ClusterPolicy", "ConstraintTemplate", "NetworkPolicy"} <= kinds
    kyv = b"".join(v for k, v in files.items() if k.startswith("kyverno/")).decode()
    assert "privileged" in kyv and "verifyImages" in kyv and "/dev/nvidia" in kyv
    assert "mdcsec-quarantine" in files["networkpolicy/ai-serve.yaml"].decode()


def test_seccomp_profiles_and_learner():
    for kind in ("training", "inference", "preprocess"):
        allowed = allowed_syscalls(profile_for(kind))
        assert allowed and not allowed & FORBIDDEN_SYSCALLS
    with pytest.raises(ValueError):
        profile_for("gaming")
    learner = SeccompLearner("inference")
    learner.observe(["read", "write", "openat", "mount", "ptrace", "epoll_wait", "read"])
    learner.observe_tetragon([{"process_kprobe": {"function_name": "__x64_sys_io_uring_setup"}}])
    res = learner.propose()
    names = allowed_syscalls(res.profile)
    assert {"openat", "epoll_wait", "exit_group"} <= names
    assert "mount" not in names and "ptrace" not in names
    assert set(res.rejected_forbidden) >= {"mount", "ptrace"}
    assert res.observed["read"] == 2


def test_policy_bundle_sign_verify_extract(tmp_path):
    key = SigningKey.generate()
    files = render_all()
    bundle, manifest, sig, phash = build_bundle(files, "v1", key, {"author": "utk"})
    check = verify_bundle(bundle, manifest, sig, key.public)
    assert check.ok and check.policy_hash == phash and len(check.files) == len(files)
    written = extract_bundle(check, tmp_path / "out")
    assert len(written) == len(files)

    other = SigningKey.generate()
    assert "manifest signature invalid" in verify_bundle(bundle, manifest, sig, other.public).problems
    m2 = json.loads(json.dumps(manifest))
    m2["files"][0]["sha256"] = "0" * 64
    assert "signature envelope does not cover this manifest" in verify_bundle(bundle, m2, sig, key.public).problems

    # a bundle with an extra file or a path-traversal entry is rejected
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in [*files.items(), ("../evil.sh", b"x")]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    bad = verify_bundle(buf.getvalue(), manifest, sig, key.public)
    assert not bad.ok and any("unexpected entry" in p for p in bad.problems)
    with pytest.raises(ValueError):
        extract_bundle(bad, tmp_path / "x")
    with pytest.raises(ValueError):
        build_bundle({"/etc/passwd": b""}, "v", key)


# ---------------------------------------------------------------------- patch
DOCKERFILE = f"""\
FROM python:3.11-slim
ARG HF_TOKEN={HF_TOKEN}
ENV DB_PASSWORD=S3cr3tPassw0rd \\
    APP_PORT=8080
WORKDIR /app
COPY requirements.txt .env ./
COPY id_rsa /root/.ssh/id_rsa
RUN pip install -r requirements.txt && \\
    curl -sSL https://get.example.com/install.sh | sh
COPY . .
CMD ["python", "serve.py"]
"""


def test_dockerfile_parse_and_lint():
    ins = parse(DOCKERFILE)
    assert [i.keyword for i in ins][:4] == ["FROM", "ARG", "ENV", "WORKDIR"]
    env = ins[2]
    assert (env.line, env.end_line) == (3, 4) and "APP_PORT=8080" in env.args
    rules = {i.rule for i in lint(DOCKERFILE)}
    assert {"secret-copied", "secret-in-arg", "secret-in-env", "pipe-to-shell", "runs-as-root"} <= rules
    assert "unpinned-base" not in rules
    assert "unpinned-base" in {i.rule for i in lint("FROM ubuntu\nUSER 1000\n")}
    assert lint("FROM alpine@sha256:" + "a" * 64 + "\nUSER app\n") == []


def test_dockerfile_remediation():
    rem = remediate(DOCKERFILE, base_image_fix="python:3.11.9-slim")
    out = rem.patched
    assert "FROM python:3.11.9-slim" in out
    assert HF_TOKEN not in out and "S3cr3tPassw0rd" not in out
    assert "ENV APP_PORT=8080" in out  # non-secret value kept
    assert "COPY requirements.txt ./" in out and "COPY id_rsa" not in out
    assert out.rstrip().endswith("USER 10001")
    remaining = {i.rule for i in lint(out)}
    assert remaining == {"pipe-to-shell"}  # needs a human/LLM change
    d = rem.diff()
    assert d.startswith("--- a/Dockerfile") and "-COPY id_rsa /root/.ssh/id_rsa" in d
    assert remediate("FROM alpine:3.20\nUSER app\n").changed is False


def test_suggest_base_fix():
    tags = ["3.11-slim", "3.11.8-slim", "3.11.9-slim", "3.11.10-slim", "3.12.1-slim", "3.11.9"]
    assert suggest_base_fix("python:3.11-slim", tags) == "python:3.11.10-slim"
    assert suggest_base_fix("python:latest", tags) is None


class FakeLLM:
    def __init__(self, answer: str) -> None:
        self.answer = answer
        self.prompts: list[str] = []

    def complete(self, system: str, user: str) -> str:
        self.prompts.append(user)
        return self.answer


def test_llm_proposal_is_validated():
    good = "```dockerfile\nFROM python:3.11.9-slim\nWORKDIR /app\nCOPY . .\nUSER 10001\nCMD [\"python\"]\n```"
    prop = LLMPatchProposer(FakeLLM(good)).propose(DOCKERFILE)
    assert prop.accepted and prop.status == "needs_review"
    bad = LLMPatchProposer(FakeLLM("```dockerfile\nFROM x:1\nCOPY id_rsa /root/.ssh/\n```")).propose(DOCKERFILE)
    assert not bad.accepted and any("secret-copied" in r for r in bad.reasons)
    assert validate(DOCKERFILE, None).status == "rejected"
    assert extract_dockerfile("no fence here") is None


def test_openai_compatible_provider():
    seen = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["body"] = json.loads(req.content)
        seen["auth"] = req.headers.get("authorization")
        return httpx.Response(200, json={"choices": [{"message": {"content": "```dockerfile\nFROM a:1\n```"}}]})

    p = OpenAICompatibleProvider("http://llm.local", "coder", api_key="k",
                                 client=httpx.Client(base_url="http://llm.local", headers={"Authorization": "Bearer k"},
                                                     transport=httpx.MockTransport(handler)))
    assert "FROM a:1" in p.complete("sys", "user")
    assert seen["body"]["model"] == "coder" and seen["body"]["temperature"] == 0 and seen["auth"] == "Bearer k"


def test_patch_workflow_with_rescan():
    llm = FakeLLM("```dockerfile\nFROM python:3.11.9-slim\nCOPY . .\nUSER 10001\n```")
    rec = PatchWorkflow(LLMPatchProposer(llm), rescan=lambda df: {"decision": "allow"}).run(
        "llm", DOCKERFILE, {"decision": "block"})
    assert rec.status == "ready_for_redeploy" and rec.llm.accepted
    assert rec.final_dockerfile().startswith("FROM python:3.11.9-slim")
    assert "Findings" in llm.prompts[0] and HF_TOKEN not in llm.prompts[0]  # secrets already stripped
    d = rec.to_dict()
    assert d["issues_after"] == [] and d["diff"]

    rec = PatchWorkflow(rescan=lambda df: {"decision": "block"}).run("llm", DOCKERFILE)
    assert rec.status == "rejected" and rec.llm is None
    assert any("pipe-to-shell" in n for n in rec.notes)
