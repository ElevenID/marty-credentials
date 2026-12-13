from __future__ import annotations

import os
import runpy
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).parents[2]
CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
WARM_CACHES = (ROOT / ".github" / "workflows" / "warm-ci-caches.yml").read_text(encoding="utf-8")
OPTIONAL_SCCACHE = (ROOT / ".github" / "actions" / "optional-sccache" / "action.yml").read_text(
    encoding="utf-8"
)
PYTHON_CI = (ROOT / "scripts" / "run-python-ci.sh").read_text(encoding="utf-8")
RETRY = ROOT / "scripts" / "retry-command.sh"


def _bash_path(path: Path) -> str:
    resolved = path.resolve()
    if os.name != "nt":
        return resolved.as_posix()
    drive = resolved.drive.rstrip(":").lower()
    relative = resolved.as_posix().split(":", 1)[1].lstrip("/")
    return f"/mnt/{drive}/{relative}"


@pytest.mark.skipif(os.name == "nt", reason="executable Bash contract runs on CI Linux")
def test_retry_command_retries_then_preserves_success(tmp_path: Path) -> None:
    counter = tmp_path / "attempts"
    command = tmp_path / "transient.sh"
    command.write_bytes(
        b"#!/usr/bin/env bash\n"
        b"count=0\n"
        b'[ ! -f "$1" ] || count=$(cat "$1")\n'
        b"count=$((count + 1))\n"
        b'printf \'%s\' "$count" > "$1"\n'
        b'[ "$count" -ge 3 ]\n'
    )

    env = os.environ.copy()
    env.update(MARTY_CI_RETRY_ATTEMPTS="3", MARTY_CI_RETRY_DELAY_SECONDS="0")
    completed = subprocess.run(
        ["bash", _bash_path(RETRY), "bash", _bash_path(command), _bash_path(counter)],
        cwd=ROOT,
        env=env,
        check=False,
    )

    assert completed.returncode == 0
    assert counter.read_text(encoding="utf-8") == "3"


@pytest.mark.skipif(os.name == "nt", reason="executable Bash contract runs on CI Linux")
def test_retry_command_exhaustion_preserves_failure(tmp_path: Path) -> None:
    counter = tmp_path / "attempts"
    command = tmp_path / "failure.sh"
    command.write_bytes(
        b"#!/usr/bin/env bash\n"
        b"count=0\n"
        b'[ ! -f "$1" ] || count=$(cat "$1")\n'
        b'printf \'%s\' "$((count + 1))" > "$1"\n'
        b"exit 23\n"
    )

    env = os.environ.copy()
    env.update(MARTY_CI_RETRY_ATTEMPTS="3", MARTY_CI_RETRY_DELAY_SECONDS="0")
    completed = subprocess.run(
        ["bash", _bash_path(RETRY), "bash", _bash_path(command), _bash_path(counter)],
        cwd=ROOT,
        env=env,
        check=False,
    )

    assert completed.returncode == 23
    assert counter.read_text(encoding="utf-8") == "3"


def test_compiler_cache_falls_back_without_suppressing_rust_gates() -> None:
    assert "continue-on-error: true" in OPTIONAL_SCCACHE
    assert "if: always()" in OPTIONAL_SCCACHE
    assert 'echo "RUSTC_WRAPPER=" >> "$GITHUB_ENV"' in OPTIONAL_SCCACHE
    assert 'echo "SCCACHE_GHA_ENABLED=false" >> "$GITHUB_ENV"' in OPTIONAL_SCCACHE
    assert "uses: ./marty-credentials/.github/actions/optional-sccache" in CI
    assert "mozilla-actions/sccache-action@" not in CI
    assert "uses: ./marty-credentials/.github/actions/optional-sccache" in WARM_CACHES
    assert "uses: ./.github/actions/optional-sccache" in WARM_CACHES
    assert "continue-on-error:" not in CI
    for command in (
        "cargo fmt --all -- --check",
        "cargo test --locked --lib --no-default-features --features native",
        "cargo test --locked --doc --no-default-features --features native",
        "cargo clippy --locked --no-default-features --features native -- -D warnings",
    ):
        assert command in CI


def test_optional_cache_action_contains_main_and_post_failure() -> None:
    install = OPTIONAL_SCCACHE.split("    - name: Install compiler cache", 1)[1].split(
        "\n    - name: Select cached or direct compiler", 1
    )[0]
    fallback = OPTIONAL_SCCACHE.split("    - name: Select cached or direct compiler", 1)[1]

    assert "main phase and its deferred post phase" in install
    assert "continue-on-error: true" in install
    assert "mozilla-actions/sccache-action@" in install
    assert "if: always()" in fallback
    assert 'steps.install.outcome }}" = success' in fallback
    assert "command -v sccache" in fallback
    assert 'echo "RUSTC_WRAPPER=" >> "$GITHUB_ENV"' in fallback


def test_private_push_skips_only_rust_warming() -> None:
    condition = "    if: github.event_name == 'workflow_dispatch' || vars.PRIVATE_FORKS_ENABLED != 'true'"
    core, rust = WARM_CACHES.split("\n  rust:", 1)
    rust, python = rust.split("\n  python:", 1)
    assert condition in rust
    assert condition not in core and condition not in python
    assert "Restore exact pinned Core wheels" in core
    assert "Populate the dependency download cache" in python


def test_local_optional_cache_action_is_checked_out_before_every_use() -> None:
    preflight = CI.split("  preflight:", 1)[1].split("\n  test-rust:", 1)[0]
    assert "cargo check --locked --no-default-features --features native" not in preflight
    assert "optional-sccache" not in preflight
    assert "Require KMS-only Core dependency graph" in preflight
    assert "Require scalar credential digest feature selection" in preflight

    ci_jobs = {
        "test-rust": CI.split("  test-rust:", 1)[1].split("\n  test-local-python-binding:", 1)[0],
        "test-local-python-binding": CI.split("  test-local-python-binding:", 1)[1].split(
            "\n  security:", 1
        )[0],
        "build-core-python-wheels": CI.split("  build-core-python-wheels:", 1)[1].split(
            "\n  test-python:", 1
        )[0],
    }
    for name, job in ci_jobs.items():
        assert job.index("actions/checkout@") < job.index(
            "uses: ./marty-credentials/.github/actions/optional-sccache"
        ), name

    warm_core = WARM_CACHES.split("  core-python-wheels:", 1)[1].split("\n  rust:", 1)[0]
    warm_rust = WARM_CACHES.split("  rust:", 1)[1].split("\n  python:", 1)[0]
    assert warm_core.index("actions/checkout@") < warm_core.index(
        "uses: ./marty-credentials/.github/actions/optional-sccache"
    )
    assert warm_rust.index("actions/checkout@") < warm_rust.index(
        "uses: ./.github/actions/optional-sccache"
    )


def test_local_binding_installs_workspace_toolchain_components_before_maturin() -> None:
    binding = CI.split("  test-local-python-binding:", 1)[1].split("\n  security:", 1)[0]
    setup = binding.split("- uses: dtolnay/rust-toolchain@", 1)[1].split(
        "\n      - name: Enable compiler cache", 1
    )[0]
    assert "toolchain: 1.97.1" in setup
    assert "components: clippy, rustfmt" in setup
    assert binding.index("components: clippy, rustfmt") < binding.index("maturin build")
    assert "CARGO_PROFILE_TEST_DEBUG=line-tables-only cargo test --locked " in binding
    assert 'test "$(git -C marty-core rev-parse HEAD)" = "$MARTY_CORE_REVISION"' in binding
    status_test = binding.index('echo "CORE_STATUS_TEST_BINARY=$binary"')
    for pid in ("core_build_pid", "binding_build_pid"):
        assert binding.index(f'wait "${pid}" || build_failed=1') < status_test
    assert binding.index('test "$build_failed" -eq 0') < status_test
    assert status_test < binding.index("Exercise mdoc preparation and signed-status Python parity")


def test_published_python_dependency_resolution_uses_bounded_retry() -> None:
    retry = "scripts/retry-command.sh"
    assert retry in PYTHON_CI
    assert f"{retry} python -m pip install --disable-pip-version-check -e '.[dev]'" in PYTHON_CI
    assert f"{retry} pip-audit . --format json --output pip-audit.json" in CI
    assert f"{retry} python -m pip install --disable-pip-version-check local-wheels/*.whl" in CI
    assert "python -m pytest tests/ -v" in PYTHON_CI
    assert "pytest rust/marty-rs/tests/python" in CI


def test_markdown_scope_requires_the_exact_first_parent_and_regular_changes(tmp_path: Path) -> None:
    classifier = runpy.run_path(str(ROOT / "scripts" / "ci_scope.py"))["scope"]

    def run_git(*args: str) -> bytes:
        return subprocess.check_output(["git", "-C", str(tmp_path), *args])

    def commit(message: str) -> str:
        run_git("add", "--all")
        run_git("commit", "-qm", message)
        return run_git("rev-parse", "HEAD").decode().strip()

    run_git("init", "-q")
    run_git("config", "user.name", "Scope fixture")
    run_git("config", "user.email", "scope@example.invalid")
    (tmp_path / "docs").mkdir()
    readme = tmp_path / "README.md"
    guide = tmp_path / "docs" / "Guide with spaces.md"
    guide.write_text("Before")
    readme.write_text("Before")
    wasm = tmp_path / "rust" / "marty-rs" / "src" / "wasm_offer.rs"
    wasm.parent.mkdir(parents=True)
    wasm.write_text("Before")
    base = commit("base")
    readme.write_text("After")
    guide.write_text("After")
    head = commit("documentation")
    with patch.dict(classifier.__globals__, {"git": run_git}):
        assert classifier(base, head) == "docs"
        assert classifier("", head) == "full"
        assert classifier(head, head) == "full"
        assert classifier(base, base) == "full"

        run_git("update-index", "--chmod=+x", "README.md")
        run_git("commit", "-qm", "executable readme")
        executable = run_git("rev-parse", "HEAD").decode().strip()
        assert classifier(head, executable) == "full"
        run_git("reset", "--hard", head)

        wasm.write_text("Changed WASM adapter")
        guide.write_text("Changed WASM guide")
        wasm_head = commit("wasm and documentation")
        assert classifier(head, wasm_head, "pull_request") == "wasm"
        assert classifier(head, wasm_head, "merge_group") == "full"
        assert classifier(head, wasm_head, "workflow_dispatch") == "full"
        assert classifier(base, wasm_head, "pull_request") == "full"
        run_git("reset", "--hard", head)

        wasm.write_text("Changed WASM with native input")
        wasm.with_name("lib.rs").write_text("Shared Rust entry point")
        mixed_native = commit("wasm and shared entry point")
        assert classifier(head, mixed_native, "pull_request") == "full"
        run_git("reset", "--hard", head)

        guide.write_text("Mixed documentation update")
        (tmp_path / "Cargo.lock").write_text("dependencies")
        mixed = commit("code and documentation")
        assert classifier(head, mixed) == "full"
        guide.unlink()
        deleted = commit("deleted guide")
        assert classifier(mixed, deleted) == "full"
