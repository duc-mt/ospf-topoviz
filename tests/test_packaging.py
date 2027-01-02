"""Tests for packaging, .env.example, PyInstaller bundling, Python version, and CI config."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.config import ENV_OVERRIDES, device_entries

ROOT = Path(__file__).resolve().parents[1]


def _parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        values[key] = value
    return values


def test_env_example_ssh_credentials_override_device_entries(monkeypatch) -> None:
    env_vars = _parse_env_file(ROOT / ".env.example")

    for var in (
        *ENV_OVERRIDES.values(),
        "OSPF_POLLER_USERNAME",
        "OSPF_POLLER_PASSWORD",
        "OSPF_POLLER_SECRET",
    ):
        monkeypatch.delenv(var, raising=False)
    for key, value in env_vars.items():
        if key.endswith("_SECRET") and not value:
            value = "enable-sec"
        monkeypatch.setenv(key, value)

    missing = [var for var in ENV_OVERRIDES.values() if var not in env_vars]
    assert missing == [], f".env.example missing SSH env var(s): {missing}"

    entries = device_entries(
        {"seeds": {"devices": [{"host": "10.0.0.1", "device_type": "cisco_ios"}]}}
    )
    assert len(entries) == 1
    assert entries[0]["username"] == "noc_operator"
    assert entries[0]["password"] == "CHANGE_ME_PASSWORD"
    assert entries[0]["secret"] == "enable-sec"


def test_init_works_from_clean_checkout_without_settings_yaml(
    tmp_path, monkeypatch
) -> None:
    import shutil

    import yaml

    import main

    tmp_base = tmp_path / "repo"
    (tmp_base / "config").mkdir(parents=True)
    shutil.copy2(
        ROOT / "config" / "settings.yaml.example",
        tmp_base / "config" / "settings.yaml.example",
    )
    workdir = tmp_path / "work"
    workdir.mkdir()
    monkeypatch.setattr(main, "BASE_DIR", tmp_base)
    monkeypatch.chdir(workdir)

    rc = main.run(main.parse_args(["--init"]))
    assert rc == main.EXIT_OK
    created = workdir / "settings.yaml"
    assert created.is_file()
    assert yaml.safe_load(created.read_text(encoding="utf-8")) == yaml.safe_load(
        (ROOT / "config" / "settings.yaml.example").read_text(encoding="utf-8")
    )


def test_pyinstaller_ci_bundle_supports_init_and_explorer_html(
    tmp_path, monkeypatch
) -> None:
    import re
    import shutil
    import sys

    import yaml

    import main
    from src.explorer import render_html

    ci_data = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    steps = ci_data["jobs"]["build-linux"]["steps"]
    pkg_step = next(s for s in steps if s.get("name") == "Package with PyInstaller")
    pairs = re.findall(r'--add-data\s+"([^":]+):([^"]+)"', pkg_step["run"])
    assert pairs, "expected --add-data flags in Package with PyInstaller step"

    fake_meipass = tmp_path / "meipass"
    fake_meipass.mkdir()
    for src_rel, dst_rel in pairs:
        src = ROOT / src_rel
        dst = fake_meipass / dst_rel
        if src.is_dir():
            shutil.copytree(
                src,
                dst,
                ignore=shutil.ignore_patterns("settings.yaml")
                if src_rel == "config"
                else None,
            )
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

    workdir = tmp_path / "run_dir"
    workdir.mkdir()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(fake_meipass), raising=False)
    monkeypatch.chdir(workdir)

    rc = main.run(main.parse_args(["--init"]))
    assert rc == main.EXIT_OK
    assert (workdir / "settings.yaml").is_file()

    scene = {"meta": {"routers": 1, "theme": "auto"}, "nodes": [], "links": []}
    html_out = render_html(scene)
    assert "<!DOCTYPE html>" in html_out


def test_frozen_render_html_fails_when_meipass_missing_explorer_html(
    tmp_path, monkeypatch
) -> None:
    import sys

    import pytest

    from src.explorer import render_html

    empty_meipass = tmp_path / "empty_meipass"
    empty_meipass.mkdir()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(empty_meipass), raising=False)

    scene = {"meta": {"routers": 1, "theme": "auto"}, "nodes": [], "links": []}
    with pytest.raises(FileNotFoundError):
        render_html(scene)


def test_requires_python_matches_stdlib_features_used() -> None:
    import ast
    import re
    import tomllib

    uses_datetime_utc = False
    py_files = [ROOT / "main.py", *(ROOT / "src").rglob("*.py")]
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ImportFrom)
                and node.module == "datetime"
                and any(alias.name == "UTC" for alias in node.names)
            ):
                uses_datetime_utc = True
                break
        if uses_datetime_utc:
            break

    assert uses_datetime_utc, "expected repo to use datetime.UTC"

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    req_py = pyproject["project"]["requires-python"]
    m = re.fullmatch(r">=(\d+)\.(\d+)", req_py)
    assert m is not None, f"unexpected requires-python format: {req_py!r}"
    assert (int(m.group(1)), int(m.group(2))) >= (3, 11)

    target_ver = pyproject["tool"]["ruff"]["target-version"]
    tm = re.fullmatch(r"py(\d)(\d+)", target_ver)
    assert tm is not None, f"unexpected ruff target-version: {target_ver!r}"
    assert (int(tm.group(1)), int(tm.group(2))) >= (3, 11)

    first_req_line = (
        (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()[0]
    )
    assert "3.10" not in first_req_line


def test_ci_tests_python_311_and_312() -> None:
    import yaml

    ci_data = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    test_job = ci_data["jobs"]["test"]
    versions = test_job["strategy"]["matrix"]["python-version"]
    assert "3.11" in versions
    assert "3.12" in versions


def test_ci_runs_ruff_format_check_and_explorer_docs_js() -> None:
    import yaml

    ci_data = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    runs = "\n".join(
        str(step.get("run", "")) for step in ci_data["jobs"]["test"]["steps"]
    )
    assert "ruff format --check" in runs
    assert "node tests/js/test_explorer_docs.js" in runs


def test_ci_uses_node24_compatible_actions() -> None:
    import yaml

    deprecated = {
        "actions/checkout@v4",
        "actions/setup-python@v5",
        "actions/setup-node@v4",
        "actions/upload-artifact@v4",
        "actions/download-artifact@v4",
        "softprops/action-gh-release@v2",
    }
    ci_data = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    used = {
        step["uses"]
        for job in ci_data["jobs"].values()
        for step in job["steps"]
        if "uses" in step
    }
    assert used.isdisjoint(deprecated), (
        f"deprecated Node 20 actions found: {used & deprecated}"
    )


def test_load_settings_does_not_autocopy_on_optional_typo_or_dry_run(tmp_path) -> None:
    import pytest

    import main
    from src.config import ConfigError, load_settings

    example = tmp_path / "settings.yaml.example"
    example.write_text("device:\n  host: 192.0.2.1\n", encoding="utf-8")

    # Optional load must not create settings.yaml
    target = tmp_path / "settings.yaml"
    assert load_settings(target, required=False) == {}
    assert not target.exists()

    # Typo / custom filename must not copy settings.yaml.example
    typo = tmp_path / "prod.yaml"
    with pytest.raises(ConfigError):
        load_settings(typo, required=True)
    assert not typo.exists()

    # CLI --dry-run must not silently create settings.yaml
    rc = main.run(main.parse_args(["--dry-run", "--config", str(target)]))
    assert rc == main.EXIT_ERROR
    assert not target.exists()

    # Explicit auto_create=True only copies default settings.yaml (with 0600 permissions)
    with pytest.raises(ConfigError):
        load_settings(typo, required=True, auto_create=True)
    assert not typo.exists()

    loaded = load_settings(target, required=True, auto_create=True)
    assert loaded == {"device": {"host": "192.0.2.1"}}
    assert (target.stat().st_mode & 0o777) == 0o600


def test_systemd_timer_does_not_require_service() -> None:
    timer_text = (ROOT / "systemd" / "ospf-topoviz.timer").read_text(encoding="utf-8")
    active_lines = [
        ln.strip()
        for ln in timer_text.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert not any(ln.startswith("Requires=") for ln in active_lines)


def test_init_creates_settings_yaml_with_0600_permissions(
    tmp_path, monkeypatch
) -> None:
    import shutil

    import main

    tmp_base = tmp_path / "repo"
    (tmp_base / "config").mkdir(parents=True)
    shutil.copy2(
        ROOT / "config" / "settings.yaml.example",
        tmp_base / "config" / "settings.yaml.example",
    )
    workdir = tmp_path / "work"
    workdir.mkdir()
    monkeypatch.setattr(main, "BASE_DIR", tmp_base)
    monkeypatch.chdir(workdir)

    assert main.run(main.parse_args(["--init"])) == main.EXIT_OK
    created = workdir / "settings.yaml"
    assert (created.stat().st_mode & 0o777) == 0o600


def test_run_sh_initializes_env_and_settings_with_0600_permissions(tmp_path) -> None:
    import shutil
    import subprocess

    (tmp_path / "scripts").mkdir()
    (tmp_path / "config").mkdir()
    (tmp_path / ".venv" / "bin").mkdir(parents=True)
    shutil.copy2(ROOT / "scripts" / "run.sh", tmp_path / "scripts" / "run.sh")
    shutil.copy2(
        ROOT / "config" / "settings.yaml.example",
        tmp_path / "config" / "settings.yaml.example",
    )
    shutil.copy2(ROOT / ".env.example", tmp_path / ".env.example")
    stub_py = tmp_path / ".venv" / "bin" / "python"
    stub_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    stub_py.chmod(0o755)

    res = subprocess.run(
        ["sh", str(tmp_path / "scripts" / "run.sh")],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert ((tmp_path / "config" / "settings.yaml").stat().st_mode & 0o777) == 0o600
    assert ((tmp_path / ".env").stat().st_mode & 0o777) == 0o600


def test_cron_script_locks_inside_data_dir_not_tmp(tmp_path) -> None:
    import shutil
    import subprocess

    script_src = ROOT / "scripts" / "run_ospf_cron.sh"
    script_text = script_src.read_text(encoding="utf-8")
    assert "/tmp/ospf-topoviz.lock" not in script_text
    assert "${ROOT_DIR}/data" in script_text or "${DATA_DIR}" in script_text

    (tmp_path / "scripts").mkdir()
    (tmp_path / ".venv" / "bin").mkdir(parents=True)
    shutil.copy2(script_src, tmp_path / "scripts" / "run_ospf_cron.sh")
    (tmp_path / "main.py").write_text("print('ok')\n", encoding="utf-8")
    stub_py = tmp_path / ".venv" / "bin" / "python"
    stub_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    stub_py.chmod(0o755)

    res = subprocess.run(
        ["bash", str(tmp_path / "scripts" / "run_ospf_cron.sh")],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert (tmp_path / "data" / ".cron.lock").exists()


@pytest.mark.parametrize("raw_false", ["false", "0", "no", "off"])
def test_string_false_booleans_in_options_parse_as_false(raw_false: str) -> None:
    from src.config import SeedsOptions
    from src.poller import PollingOptions
    from src.visualizer import VisualOptions

    assert (
        SeedsOptions.from_settings({"seeds": {"require_all": raw_false}}).require_all
        is False
    )
    poll_opts = PollingOptions.from_settings(
        {
            "require_all": raw_false,
            "neighbors": raw_false,
            "routes": raw_false,
            "external": raw_false,
            "opaque_te": raw_false,
        }
    )
    assert poll_opts.require_all is False
    assert poll_opts.neighbors is False
    assert poll_opts.routes is False
    assert poll_opts.external is False
    assert poll_opts.opaque_te is False
    vis_opts = VisualOptions.from_settings(
        {
            "show_interfaces": raw_false,
            "cost_weighted_lines": raw_false,
            "area_clusters": raw_false,
        }
    )
    assert vis_opts.show_interfaces is False
    assert vis_opts.cost_weighted_lines is False
    assert vis_opts.area_clusters is False


def test_run_bat_loads_env_checks_pip_error_and_avoids_linux_lockfile() -> None:
    text = (ROOT / "scripts" / "run.bat").read_text(encoding="utf-8")
    assert "for /f" in text.lower()
    assert ".env" in text
    assert "requirements.lock" not in text
    assert "requirements.txt" in text
    pip_idx = text.find("pip")
    assert pip_idx != -1
    assert "ERRORLEVEL" in text[pip_idx:]


def test_run_sh_supports_windows_scripts_python_exe_on_git_bash(tmp_path) -> None:
    import shutil
    import subprocess

    (tmp_path / "scripts").mkdir()
    (tmp_path / "config").mkdir()
    (tmp_path / ".venv" / "Scripts").mkdir(parents=True)
    shutil.copy2(ROOT / "scripts" / "run.sh", tmp_path / "scripts" / "run.sh")
    shutil.copy2(
        ROOT / "config" / "settings.yaml.example",
        tmp_path / "config" / "settings.yaml.example",
    )
    shutil.copy2(ROOT / ".env.example", tmp_path / ".env.example")
    marker = tmp_path / "ran_win_python"
    stub_py = tmp_path / ".venv" / "Scripts" / "python.exe"
    stub_py.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 0\n", encoding="utf-8")
    stub_py.chmod(0o755)

    res = subprocess.run(
        ["sh", str(tmp_path / "scripts" / "run.sh")],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert marker.exists()


def test_dockerfile_does_not_override_settings_yaml_host_or_port(monkeypatch) -> None:
    from src.config import ServerOptions

    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "OSPF_MONITOR_HOST=" not in dockerfile
    assert "OSPF_MONITOR_PORT=" not in dockerfile
    assert "OSPF_MONITOR_DEFAULT_HOST=0.0.0.0" in dockerfile

    for key in (
        "OSPF_MONITOR_HOST",
        "OSPF_MONITOR_PORT",
        "OSPF_MONITOR_POLL_INTERVAL",
        "OSPF_MONITOR_POLL_COOLDOWN",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("OSPF_MONITOR_DEFAULT_HOST", "0.0.0.0")
    opts_cfg = ServerOptions.from_settings(
        {"server": {"host": "127.0.0.1", "port": 9090}}
    )
    assert (opts_cfg.host, opts_cfg.port) == ("127.0.0.1", 9090)
    opts_default = ServerOptions.from_settings({})
    assert (opts_default.host, opts_default.port) == ("0.0.0.0", 8080)


def test_ci_release_does_not_mark_main_branch_builds_as_latest_release() -> None:
    ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    release_section = ci_text.split("  release:\n", 1)[1]
    assert 'make_latest: "true"' not in release_section
    assert "${{ steps.release_info.outputs.make_latest }}" in release_section
    assert "make_latest=false" in release_section
    assert "prerelease=true" in release_section
    assert "${{ github.ref }}" not in release_section
    assert "$GITHUB_REF" in release_section


def test_requirements_lock_targets_supported_python_311_or_312() -> None:
    header = "\n".join(
        (ROOT / "requirements.lock").read_text(encoding="utf-8").splitlines()[:10]
    )
    assert "Python 3.14" not in header
    assert "3.11" in header or "3.12" in header


def test_dockerfile_keeps_app_code_root_owned_and_writable_dirs_minimal() -> None:
    lines = [
        ln.strip()
        for ln in (ROOT / "Dockerfile").read_text(encoding="utf-8").splitlines()
    ]
    for target in ("main.py", "src", "samples", "config/settings.yaml.example"):
        matching = [
            ln for ln in lines if ln.startswith("COPY ") and target in ln.split()
        ]
        assert matching, f"missing COPY instruction for {target}"
        for ln in matching:
            assert "--chown=appuser:appuser" not in ln, (
                f"app code must stay root-owned: {ln}"
            )
    chown_lines = [ln for ln in lines if "chown" in ln and "appuser:appuser" in ln]
    assert chown_lines
    joined = " ".join(chown_lines)
    assert "/app/data" in joined
    assert "/app/output" in joined
    assert "/app/config" not in joined
    assert "/app/src" not in joined


def test_systemd_service_hardening_directives() -> None:
    active_lines = [
        ln.strip()
        for ln in (ROOT / "systemd" / "ospf-topoviz.service")
        .read_text(encoding="utf-8")
        .splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    rw_lines = [ln for ln in active_lines if ln.startswith("ReadWritePaths=")]
    assert rw_lines
    rw_tokens = rw_lines[0].split("=", 1)[1].split()
    assert "/tmp" not in rw_tokens

    required = {
        "CapabilityBoundingSet=",
        "ProtectKernelTunables=true",
        "ProtectKernelModules=true",
        "ProtectControlGroups=true",
        "LockPersonality=true",
        "RestrictRealtime=true",
        "RestrictSUIDSGID=true",
        "UMask=0077",
    }
    missing = sorted(required - set(active_lines))
    assert missing == [], f"missing systemd hardening directives: {missing}"


def test_run_sh_enables_set_eu_and_cron_script_avoids_double_cleanup() -> None:
    import subprocess

    run_sh = ROOT / "scripts" / "run.sh"
    active_run = [
        ln.strip()
        for ln in run_sh.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert "set -eu" in active_run
    assert subprocess.run(["sh", "-n", str(run_sh)], check=False).returncode == 0

    cron_sh = ROOT / "scripts" / "run_ospf_cron.sh"
    active_cron = [
        ln.strip()
        for ln in cron_sh.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    cleanup_traps = [ln for ln in active_cron if ln.startswith("trap cleanup ")]
    assert cleanup_traps == ["trap cleanup EXIT"]


def test_pyproject_build_system_and_console_script_metadata() -> None:
    import tomllib

    import main

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    build_sys = pyproject["build-system"]
    assert build_sys["build-backend"] == "setuptools.build_meta"
    assert any("setuptools" in req for req in build_sys["requires"])
    assert (
        pyproject["project"]["urls"]["Repository"]
        == "https://github.com/duc-mt/ospf-topoviz"
    )
    assert pyproject["project"]["scripts"]["ospf-topoviz"] == "main:main"
    assert "explorer.html" in pyproject["tool"]["setuptools"]["package-data"]["src.web"]
    assert callable(main.main)
    assert (ROOT / "src" / "web" / "explorer.html").is_file()


def test_docs_and_config_examples_have_no_stale_urls_duplicate_yaml_keys_or_drift(
    monkeypatch, capsys
) -> None:
    import re

    import yaml

    import main

    # 1. No stale URLs, hardcoded home file:// links, or wrong lock path
    doc_paths = [
        ROOT / "README.md",
        ROOT / "pyproject.toml",
        ROOT / "systemd" / "ospf-topoviz.service",
        ROOT / "systemd" / "ospf-topoviz.timer",
        ROOT / "docs" / "TELEGRAM_ALERTING.md",
    ]
    forbidden = (
        "ospf-lsdb-monitor",
        "m-duc/ospf-topoviz",
        "file:///home/",
        "/tmp/ospf_topoviz.lock",
    )
    for path in doc_paths:
        text = path.read_text(encoding="utf-8")
        for needle in forbidden:
            assert needle not in text, f"stale reference {needle!r} found in {path}"

    # 2. README yaml code blocks have no duplicate mapping keys
    class _StrictLoader(yaml.SafeLoader):
        pass

    def _construct_mapping(loader, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in mapping:
                raise ValueError(f"duplicate YAML key: {key!r}")
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    _StrictLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping
    )
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    yaml_blocks = re.findall(r"```yaml\n(.*?)```", readme, flags=re.DOTALL)
    assert yaml_blocks, "expected at least one yaml block in README.md"
    for block in yaml_blocks:
        yaml.load(block, Loader=_StrictLoader)  # noqa: S506 - SafeLoader subclass

    # 3. settings.yaml.example lets OSPF_MONITOR_USERNAME/PASSWORD override all 3 devices
    monkeypatch.setenv("OSPF_MONITOR_USERNAME", "env_user")
    monkeypatch.setenv("OSPF_MONITOR_PASSWORD", "env_pass")
    monkeypatch.delenv("OSPF_MONITOR_SECRET", raising=False)
    example_cfg = yaml.safe_load(
        (ROOT / "config" / "settings.yaml.example").read_text(encoding="utf-8")
    )
    entries = device_entries(example_cfg)
    assert len(entries) == 3
    for entry in entries:
        assert entry["username"] == "env_user", entry
        assert entry["password"] == "env_pass", entry

    # 4. Every CLI flag from main.parse_args(["--help"]) is documented in README.md
    with pytest.raises(SystemExit):
        main.parse_args(["--help"])
    help_text = capsys.readouterr().out
    flags = sorted(set(re.findall(r"--[a-z][a-z0-9-]+", help_text)) - {"--help"})
    missing_flags = [f for f in flags if f not in readme]
    assert missing_flags == [], f"CLI flags missing from README.md: {missing_flags}"

    # 5. aruba_aoscx and HTTP endpoints documented in README.md
    assert "aruba_aoscx" in readme
    for ep in (
        "/api/events",
        "/api/events/histogram",
        "/api/events/stream",
        "/api/ingest/lsdb",
        "/metrics",
    ):
        assert ep in readme, f"endpoint {ep!r} missing from README.md"

    # 6. data/.cron.lock documented in docs/TELEGRAM_ALERTING.md
    tg_doc = (ROOT / "docs" / "TELEGRAM_ALERTING.md").read_text(encoding="utf-8")
    assert "data/.cron.lock" in tg_doc
