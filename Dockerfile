# Everything needed to build, test and demonstrate the project, on Linux.
# Debian trixie ships OpenSSL 3.5, the first series with ML-KEM.
FROM python:3.12-slim-trixie

RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake g++ ninja-build libssl-dev openssl pkg-config \
 && rm -rf /var/lib/apt/lists/* \
 && pkg-config --atleast-version=3.5 libcrypto \
 && openssl list -kem-algorithms | grep -q ML-KEM-768 \
 && openssl version

RUN useradd --create-home app && mkdir /app && chown app:app /app
USER app
WORKDIR /app
ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1

COPY --chown=app:app backend/requirements.txt backend/requirements-dev.txt backend/
RUN python -m venv .venv && pip install --no-cache-dir -r backend/requirements-dev.txt

COPY --chown=app:app shim shim
COPY --chown=app:app examples examples
RUN cmake -S shim -B shim/build -G Ninja \
 && cmake --build shim/build \
 && cmake -S shim -B shim/build-sanitize -G Ninja -DCMAKE_BUILD_TYPE=Debug -DPQC_SHIM_SANITIZE=ON \
 && cmake --build shim/build-sanitize

COPY --chown=app:app backend backend
COPY --chown=app:app system_simulation system_simulation
COPY --chown=app:app docs docs

CMD ["sh", "shim/scripts/tests.sh"]
