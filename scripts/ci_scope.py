"""Select native builds conservatively from a GitHub candidate and its first parent."""

import os
import subprocess
from pathlib import Path


WASM_ONLY_PATHS = {
    b"rust/marty-rs/src/wasm.rs",
    b"rust/marty-rs/src/wasm_offer.rs",
    b"rust/marty-rs/tests/packaged-wasm.cjs",
}


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)


def scope(base: str, head: str, event: str = "") -> str:
    if not base or not head:
        return "full"
    try:
        if git("rev-parse", "HEAD").strip().decode() != head:
            return "full"
        if git("rev-parse", "HEAD^1").strip().decode() != base:
            return "full"
        changes = git("diff", "--raw", "--no-renames", "-z", base, head, "--")
    except subprocess.CalledProcessError:
        return "full"
    if not changes:
        return "full"

    entries = changes.rstrip(b"\0").split(b"\0")
    mode = "docs"
    for change, path in zip(entries[::2], entries[1::2], strict=True):
        old_mode, new_mode, _, _, status = change.split()
        if (old_mode, new_mode, status) != (b":100644", b"100644", b"M"):
            return "full"
        if path == b"README.md" or (path.startswith(b"docs/") and path.endswith(b".md")):
            continue
        if event != "pull_request" or path not in WASM_ONLY_PATHS:
            return "full"
        mode = "wasm"
    return mode


if __name__ == "__main__":
    mode = scope(
        os.environ.get("BASE_SHA", ""),
        os.environ.get("HEAD_SHA", ""),
        os.environ.get("GITHUB_EVENT_NAME", ""),
    )
    print(f"Credentials CI scope: {mode}")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        print(f"mode={mode}", file=output)
