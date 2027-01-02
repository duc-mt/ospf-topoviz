"""Tests for passive FRR sidecar safety directives, compose mounts, and fail-closed entrypoint (C3)."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
FRR_TEMPLATE = REPO_ROOT / "passive" / "frr" / "frr.conf.j2"
COMPOSE_FILE = REPO_ROOT / "docker-compose.passive.yml"
ENTRYPOINT_SH = REPO_ROOT / "passive" / "entrypoint.sh"
ATTACH_SH = REPO_ROOT / "passive" / "filter" / "attach_filter.sh"


def test_frr_template_enforces_passive_safety_directives() -> None:
    text = FRR_TEMPLATE.read_text(encoding="utf-8")
    assert "no ip forwarding" in text
    assert re.search(r"^\s*ip forwarding\s*$", text, re.MULTILINE) is None
    assert "max-metric router-lsa administrative" in text
    assert "ip ospf priority 0" in text
    assert "route-map TO_KERNEL deny 200" in text


def test_docker_compose_passive_has_valid_mounts_shared_vtysh_and_extra_hosts() -> None:
    data = yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))
    services = data["services"]
    frr = services["ospf-passive-frr"]
    exp = services["ospf-passive-exporter"]

    for svc_name, svc in (("ospf-passive-frr", frr), ("ospf-passive-exporter", exp)):
        for vol in svc.get("volumes") or ():
            host = str(vol).split(":", 1)[0]
            if host.startswith("./"):
                assert (REPO_ROOT / host).exists(), (
                    f"{svc_name} mounts missing path {host}"
                )

    assert "host.docker.internal:host-gateway" in (frr.get("extra_hosts") or [])
    assert (REPO_ROOT / "passive" / "Dockerfile").exists()
    assert exp.get("build", {}).get("dockerfile") == "passive/Dockerfile"

    frr_run_vols = {
        str(v).split(":", 1)[0]
        for v in (frr.get("volumes") or ())
        if len(str(v).split(":")) >= 2 and str(v).split(":")[1] == "/var/run/frr"
    }
    exp_run_vols = {
        str(v).split(":", 1)[0]
        for v in (exp.get("volumes") or ())
        if len(str(v).split(":")) >= 2 and str(v).split(":")[1] == "/var/run/frr"
    }
    assert frr_run_vols and frr_run_vols == exp_run_vols


def test_passive_entrypoint_renders_config_and_fails_closed_when_filter_fails(
    tmp_path: Path,
) -> None:
    assert ENTRYPOINT_SH.exists()
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    log_file = tmp_path / "calls.log"
    conf_out = tmp_path / "frr.conf"

    attach_ok = tmp_path / "attach_ok.sh"
    attach_ok.write_text(
        f'#!/usr/bin/env bash\necho "ATTACH:$*" >> "{log_file}"\nexit 0\n',
        encoding="utf-8",
    )
    attach_ok.chmod(0o755)

    attach_fail = tmp_path / "attach_fail.sh"
    attach_fail.write_text(
        f'#!/usr/bin/env bash\necho "ATTACH_FAIL:$*" >> "{log_file}"\nexit 1\n',
        encoding="utf-8",
    )
    attach_fail.chmod(0o755)

    fake_start = tmp_path / "docker-start"
    fake_start.write_text(
        f'#!/usr/bin/env bash\necho "START:$*" >> "{log_file}"\nexit 0\n',
        encoding="utf-8",
    )
    fake_start.chmod(0o755)

    fake_iptables = fake_bin / "iptables"
    fake_iptables.write_text(
        f'#!/usr/bin/env bash\necho "IPTABLES:$*" >> "{log_file}"\nexit 0\n',
        encoding="utf-8",
    )
    fake_iptables.chmod(0o755)

    fake_sysctl = fake_bin / "sysctl"
    fake_sysctl.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    fake_sysctl.chmod(0o755)

    base_env = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "FRR_TEMPLATE": str(FRR_TEMPLATE),
        "FRR_CONF_OUT": str(conf_out),
        "FRR_START_BIN": str(fake_start),
        "OSPF_PASSIVE_IFACE": "gre1",
        "OSPF_PASSIVE_ROUTER_ID": "10.0.0.99",
        "OSPF_PASSIVE_CIDR": "192.0.2.0/30",
        "OSPF_PASSIVE_AREA": "0.0.0.0",
    }

    # Failure path: must block egress proto 89 and never start FRR
    res_fail = subprocess.run(
        ["bash", str(ENTRYPOINT_SH)],
        env={**base_env, "ATTACH_FILTER_BIN": str(attach_fail)},
        capture_output=True,
        text=True,
    )
    assert res_fail.returncode != 0
    calls_fail = log_file.read_text(encoding="utf-8")
    assert "IPTABLES:-I OUTPUT -p 89 -j DROP" in calls_fail
    assert "START:" not in calls_fail

    # Success path: renders config cleanly with safety directives and execs docker-start
    log_file.write_text("", encoding="utf-8")
    res_ok = subprocess.run(
        ["bash", str(ENTRYPOINT_SH)],
        env={**base_env, "ATTACH_FILTER_BIN": str(attach_ok)},
        capture_output=True,
        text=True,
    )
    assert res_ok.returncode == 0, res_ok.stderr
    rendered = conf_out.read_text(encoding="utf-8")
    assert "{{" not in rendered
    assert "interface gre1" in rendered
    assert "ospf router-id 10.0.0.99" in rendered
    assert "network 192.0.2.0/30 area 0.0.0.0" in rendered
    assert "no ip forwarding" in rendered
    assert "max-metric router-lsa administrative" in rendered
    assert "ip ospf priority 0" in rendered
    assert "START:" in log_file.read_text(encoding="utf-8")


def test_passive_shell_scripts_pass_bash_syntax_check() -> None:
    for script in (ENTRYPOINT_SH, ATTACH_SH):
        assert script.exists(), f"missing script: {script}"
        res = subprocess.run(
            ["bash", "-n", str(script)], capture_output=True, text=True
        )
        assert res.returncode == 0, f"{script} failed bash -n:\n{res.stderr}"


def test_docker_compose_passive_hardens_capabilities_user_and_mounts() -> None:
    data = yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))
    frr = data["services"]["ospf-passive-frr"]
    exp = data["services"]["ospf-passive-exporter"]

    assert "ALL" in (frr.get("cap_drop") or [])
    assert "no-new-privileges:true" in (frr.get("security_opt") or [])

    user = str(exp.get("user") or "").strip()
    assert user and user not in ("root", "0", "0:0")
    assert "ALL" in (exp.get("cap_drop") or [])
    assert "no-new-privileges:true" in (exp.get("security_opt") or [])
    assert exp.get("read_only") is True

    exp_vols = [str(v) for v in (exp.get("volumes") or ())]
    assert not any(v.startswith(".:/app") for v in exp_vols)
    assert any(v.startswith("./passive:/app/passive:ro") for v in exp_vols)
    assert any(v.startswith("./src:/app/src:ro") for v in exp_vols)
