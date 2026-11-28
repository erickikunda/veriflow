import re
from pathlib import Path

ROOT = Path(__file__).parents[1]
RECIPE = ROOT / "containers" / "Containerfile.pr-scan-api"


def test_recipe_copies_only_files_that_exist():
    sources = re.findall(r"^COPY (?!--from)(\S+) ", RECIPE.read_text(), re.M)
    assert "containers/requirements-api.lock" in sources
    for source in sources:
        if source.startswith("dist/"):
            continue  # built by `uv build` before the image
        assert (ROOT / source).exists(), source


def test_api_lock_pins_the_server_stack_with_hashes():
    lock = (ROOT / "containers" / "requirements-api.lock").read_text()
    assert "uv export --frozen --extra api" in lock
    for name in ("fastapi", "uvicorn", "starlette", "cryptography", "pydantic", "sqlalchemy"):
        block = re.search(
            rf"^{name}==[^\n]*\\\n((?:\s+--hash=sha256:[0-9a-f]{{64}}.*\n)+)", lock, re.M
        )
        assert block, name


def test_image_runs_unprivileged_with_a_state_volume():
    text = RECIPE.read_text()
    assert "USER 1001:0" in text.split("ENTRYPOINT")[0]
    assert '"--state-dir", "/state"' in text and "EXPOSE 8080" in text
    assert "--require-hashes" in text and "HEALTHCHECK" in text
