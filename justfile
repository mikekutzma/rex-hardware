default:
    @just --list

setup:
    uv sync --locked --extra esp

test:
    uv run --locked --extra esp python -m unittest discover -s tests -v

check-rex:
    rex config check examples/rex.lua

discover:
    uv run --locked rex-hardware discover
