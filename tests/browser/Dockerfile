ARG UV_IMAGE
ARG PLAYWRIGHT_IMAGE
FROM ${UV_IMAGE} AS uv
FROM ${PLAYWRIGHT_IMAGE}
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /work
COPY . /work
ENV PYTHON_DOTENV_DISABLED=1 KESTREL_SKIP_DOTENV=1 KESTREL_PHOENIX_ENABLED=0 KESTREL_TRACING_ENABLED=0 UV_LINK_MODE=copy
RUN npm ci --prefix web --no-audit --no-fund
ARG RELEASE_WHEELS=0
RUN if [ "$RELEASE_WHEELS" = 1 ]; then \
    uv sync --locked --extra test --no-install-project --no-install-package kestrel-sovereign --python 3.14 \
    && uv pip install --python /work/.venv/bin/python /work/wheels/*.whl -r requirements/mcp-tasks-sdk.txt \
    && uv pip check --python /work/.venv/bin/python \
    && .venv/bin/python -I tests/release/verify_wheels.py \
    && .venv/bin/python -m pytest -q --runxfail tests/unit/test_mrtr_native.py::test_empty_input_map_retry_drops_the_previous_request_state; \
  else \
    uv sync --locked --extra test --python 3.14; \
  fi
CMD ["uv", "run", "--no-sync", "python", "-m", "pytest", "tests/browser", "-q", "-x", "--timeout=60", "--junitxml=/work/native-browser.xml"]
