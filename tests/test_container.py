from __future__ import annotations

import os
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "Dockerfile"
DOCKERIGNORE = ROOT / ".dockerignore"
WORKFLOW = ROOT / ".github" / "workflows" / "quality.yml"
README = ROOT / "README.md"
ENTRYPOINT = ROOT / "docker" / "entrypoint.sh"


def _dockerfile() -> str:
    return DOCKERFILE.read_text(encoding="utf-8")


def _stages(text: str) -> dict[str, str]:
    """Map each named stage to its instructions."""
    parts = re.split(r"^FROM\s+\S+\s+AS\s+(\S+)\s*$", text, flags=re.MULTILINE)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts), 2)}


def _arg_default(text: str, name: str) -> str:
    match = re.search(rf"^ARG {name}=(\S+)$", text, flags=re.MULTILINE)
    assert match, name
    return match.group(1)


def test_entrypoint_is_cli() -> None:
    """REQ-0011-01."""
    stages = _stages(_dockerfile())
    assert 'ENTRYPOINT ["heimdall-entrypoint"]' in stages["slim"]
    assert (
        "COPY --chmod=0755 docker/entrypoint.sh /usr/local/bin/heimdall-entrypoint"
        in stages["slim"]
    )
    assert ENTRYPOINT.read_text(encoding="utf-8").rstrip().endswith('exec heimdall "$@"')


def test_base_images_pinned_by_digest() -> None:
    """REQ-0011-02."""
    text = _dockerfile()
    images = {
        name: image
        for image, name in re.findall(r"^FROM\s+(\S+)\s+AS\s+(\S+)\s*$", text, flags=re.MULTILINE)
    }
    for name in ("python-base", "uv-base"):
        image = images[name]
        assert re.fullmatch(r"[^@\s]+:[^@\s]+@sha256:[0-9a-f]{64}", image), image
    assert _arg_default(text, "PYTHON_IMAGE") == "python-base"
    assert _arg_default(text, "UV_IMAGE") == "uv-base"
    assert images["builder"] == images["slim"] == "${PYTHON_IMAGE}"
    assert images["uv"] == "${UV_IMAGE}"
    assert set(images.values()) == {
        images["python-base"],
        images["uv-base"],
        "${PYTHON_IMAGE}",
        "${UV_IMAGE}",
        "slim",
    }
    assert images["uv-base"].startswith("ghcr.io/astral-sh/uv:")


@pytest.mark.parametrize("image_case", ["missing", "valid", "duplicate", "bad_digest", "actual"])
def test_ci_extracts_exactly_one_pinned_uv_version(tmp_path: Path, image_case: str) -> None:
    """REQ-0011-02: CI derives the uv version and rejects missing or ambiguous pins."""
    workflow = WORKFLOW.read_text(encoding="utf-8")
    script = re.search(
        r"      - name: Read uv version from Dockerfile\n"
        r"        id: uv-version\n        shell: bash\n        run: \|\n"
        r"((?:          .*\n)+)",
        workflow,
    )
    assert script
    image = "FROM ghcr.io/astral-sh/uv:0.99.42@sha256:" + "a" * 64 + " AS uv-base\n"
    dockerfile = {
        "missing": "",
        "valid": image,
        "duplicate": image * 2,
        "bad_digest": image.replace("a" * 64, "a" * 63),
        "actual": _dockerfile(),
    }[image_case]
    (tmp_path / "Dockerfile").write_text(dockerfile, encoding="utf-8")
    output = tmp_path / "output"
    bash = shutil.which("bash")
    assert bash
    result = subprocess.run(  # noqa: S603 - execute the checked-in workflow step
        [bash, "-e", "-o", "pipefail", "-c", textwrap.dedent(script.group(1))],
        cwd=tmp_path,
        env={**os.environ, "GITHUB_OUTPUT": str(output)},
        capture_output=True,
        text=True,
        check=False,
    )
    if image_case in ("valid", "actual"):
        assert result.returncode == 0, result.stderr
        version = re.search(r"^FROM ghcr.io/astral-sh/uv:([^@]+)@", dockerfile, re.MULTILINE)
        assert version
        assert output.read_text(encoding="utf-8") == f"version={version.group(1)}\n"
    else:
        assert result.returncode != 0
        assert "Expected exactly one digest-pinned uv-base image" in result.stderr
        assert not output.exists()


def test_installs_locked_dependencies_on_project_python() -> None:
    """REQ-0011-03."""
    text = _dockerfile()
    builder = _stages(text)["builder"]
    syncs = re.findall(r"uv sync ([^\n]+)", builder)
    assert len(syncs) == 2
    for options in syncs:
        for flag in ("--locked", "--no-dev"):
            assert flag in options
        assert "--all-extras" not in options
    assert "--no-editable" in syncs[-1]
    python = (ROOT / ".python-version").read_text(encoding="utf-8").strip()
    assert re.search(rf"^FROM python:{re.escape(python)}-.* AS python-base$", text, re.MULTILINE)
    assert f"UV_PYTHON=/usr/local/bin/python{python}" in builder
    assert "UV_PYTHON_DOWNLOADS=never" in builder


def test_runs_as_non_root_and_supports_arbitrary_uid() -> None:
    """REQ-0011-04."""
    text = _dockerfile()
    stages = _stages(text)
    uid = _arg_default(text, "HEIMDALL_UID")
    assert uid != "0"
    for name in ("slim", "full"):
        users = re.findall(r"^USER (\S+)$", stages[name], flags=re.MULTILINE)
        assert users
        assert users[-1] == "${HEIMDALL_UID}:${HEIMDALL_UID}"
    assert "chmod 1777 /home/heimdall /work" in stages["slim"]
    assert "HOME=/home/heimdall" in stages["slim"]


def test_working_directory_is_work() -> None:
    """REQ-0011-05."""
    assert re.search(r"^WORKDIR /work$", _stages(_dockerfile())["slim"], flags=re.MULTILINE)


def test_external_tools_on_path() -> None:
    """REQ-0011-06."""
    stages = _stages(_dockerfile())
    assert 'PATH="/opt/heimdall/bin:${PATH}"' in stages["slim"]
    assert "COPY --from=builder /opt/heimdall /opt/heimdall" in stages["slim"]
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for package in ("prowler==", "zizmor==", "actionlint-py=="):
        assert package in pyproject


def test_full_is_default_and_only_full_has_gcloud() -> None:
    """REQ-0011-07."""
    text = _dockerfile()
    stages = _stages(text)
    assert list(stages)[-1] == "full"
    assert re.search(r"^FROM slim AS full$", text, flags=re.MULTILINE)
    full = stages["full"]
    assert re.fullmatch(r"\d+\.\d+\.\d+-\d+", _arg_default(text, "GCLOUD_CLI_VERSION"))
    assert '"google-cloud-cli=${GCLOUD_CLI_VERSION}"' in full
    assert '"google-cloud-cli-gke-gcloud-auth-plugin=${GCLOUD_CLI_VERSION}"' in full
    assert "signed-by=/usr/share/keyrings/cloud.google.gpg" in full
    assert "35BAA0B33E9EB396F59CA838C0BA5CE6DC6315A3" in full
    assert "/usr/lib/google-cloud-sdk/bin" in full
    for name in ("builder", "slim"):
        assert "google-cloud-cli" not in stages[name]


def test_build_context_excludes_sensitive_files() -> None:
    """REQ-0011-08."""
    lines = {
        line.strip()
        for line in DOCKERIGNORE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }
    assert "*" in lines
    for pattern in (".env", ".reports/", "reports/", "*.sarif", ".venv/", ".git/"):
        assert pattern in lines
    allowed = {line[1:] for line in lines if line.startswith("!")}
    assert allowed == {
        "pyproject.toml",
        "uv.lock",
        "README.md",
        "src/",
        "packages/",
        "docker/entrypoint.sh",
    }


def test_image_contains_no_credentials() -> None:
    """REQ-0011-09."""
    text = _dockerfile()
    declarations = re.findall(r"^\s*(?:ENV|ARG)\s+(.+?)(?<!\\)$", text, flags=re.MULTILINE)
    declarations += re.findall(r"^\s+([A-Z_]+=\S+)", text, flags=re.MULTILINE)
    secret = re.compile(r"TOKEN|SECRET|PASSWORD|CREDENTIAL|_KEY\b", re.IGNORECASE)
    assert not [d for d in declarations if secret.search(d.split("=", 1)[0])]
    copies = re.findall(r"^COPY\s+(?!--from)(.+)$", text, flags=re.MULTILINE)
    sources = {
        source for line in copies for source in line.split()[:-1] if not source.startswith("--")
    }
    assert sources == {
        "pyproject.toml",
        "uv.lock",
        "packages",
        "README.md",
        "src",
        "docker/entrypoint.sh",
    }


def _run_entrypoint(tmp_path: Path, *, gcloud: bool, writable: bool) -> tuple[Path, str]:
    home = tmp_path / "home"
    config = home / ".config" / "gcloud"
    (config / "logs").mkdir(parents=True)
    (config / "credentials.db").write_text("creds", encoding="utf-8")
    (config / "logs" / "old.log").write_text("log", encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    # Do not expose a host-installed gcloud, including on GitHub Actions runners.
    for command in ("mktemp", "tar"):
        executable = shutil.which(command)
        assert executable, command
        (bin_dir / command).symlink_to(executable)
    fake = bin_dir / "heimdall"
    fake.write_text('#!/bin/sh\necho "${CLOUDSDK_CONFIG:-unset} $*"\n', encoding="utf-8")
    fake.chmod(0o755)
    if gcloud:
        (bin_dir / "gcloud").write_text("#!/bin/sh\n", encoding="utf-8")
        (bin_dir / "gcloud").chmod(0o755)
    if not writable:
        config.chmod(0o555)
    sh = shutil.which("sh")
    assert sh
    try:
        completed = subprocess.run(  # noqa: S603 - fixed local script, fake tools
            [sh, str(ENTRYPOINT), "scan", "gke"],
            env={
                "HOME": str(home),
                "PATH": str(bin_dir),
                "TMPDIR": str(tmp_path),
            },
            capture_output=True,
            text=True,
            check=True,
        )
    finally:
        config.chmod(0o755)
    return config, completed.stdout.strip()


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs a non-root POSIX shell")
def test_entrypoint_copies_read_only_gcloud_config(tmp_path: Path) -> None:
    """REQ-0011-12."""
    _, output = _run_entrypoint(tmp_path, gcloud=True, writable=False)
    copy, args = output.split(" ", 1)
    assert args == "scan gke"
    copied = Path(copy)
    assert copied.parent == tmp_path
    assert (copied / "credentials.db").read_text(encoding="utf-8") == "creds"
    assert not (copied / "logs").exists()
    assert copied.stat().st_mode & 0o077 == 0


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs a non-root POSIX shell")
@pytest.mark.parametrize(("gcloud", "writable"), [(True, True), (False, False), (False, True)])
def test_entrypoint_leaves_config_alone_otherwise(
    tmp_path: Path, gcloud: bool, writable: bool
) -> None:
    """REQ-0011-12."""
    _, output = _run_entrypoint(tmp_path, gcloud=gcloud, writable=writable)
    assert output == "unset scan gke"


def test_ci_builds_and_smoke_tests_both_targets() -> None:
    """REQ-0011-10."""
    text = WORKFLOW.read_text(encoding="utf-8")
    assert re.search(r"^  container:$", text, flags=re.MULTILINE)
    assert "docker build --target slim --tag heimdall:slim ." in text
    assert "docker build --tag heimdall:full ." in text
    for command in (
        "--version",
        "checks --format json",
        '--entrypoint prowler "$image" --version',
        '--entrypoint trivy "$image" --version',
        '--entrypoint zizmor "$image" --version',
        '--entrypoint actionlint "$image" -version',
        "--entrypoint gcloud heimdall:full --version",
        "--entrypoint gke-gcloud-auth-plugin heimdall:full --version",
        "--user 4242:4242",
    ):
        assert command in text, command


def test_readme_documents_container_usage() -> None:
    """REQ-0011-11."""
    text = README.read_text(encoding="utf-8")
    assert "## Running in a container" in text
    for snippet in (
        "docker build -t heimdall .",
        "docker build --target slim",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "/home/heimdall/.config/gcloud",
        "/home/heimdall/.kube/config",
        "-e GITHUB_TOKEN",
        '--user "$(id -u):$(id -g)"',
        "google-github-actions/auth",
    ):
        assert snippet in text, snippet
