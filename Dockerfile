# syntax=docker/dockerfile:1

# ---------- Builder ----------
FROM cgr.dev/chainguard/python:latest-dev AS builder

USER root
WORKDIR /app

# Build toolchain and headers for the native extensions pacu depends on
# (python-jq -> jq/oniguruma, readline -> readline/ncurses, SQLAlchemy -> sqlite3).
RUN apk add --no-cache \
        build-base \
        jq-dev \
        oniguruma-dev \
        readline-dev \
        sqlite-dev \
        python3-dev \
        linux-headers \
        pkgconf

# Build the interpreter used at runtime. A minimal venv is created (no pip needed);
# the actual dependencies live in /app/site-packages and are found via PYTHONPATH.
RUN rm -rf /app/venv \
 && (python -m venv --without-pip /app/venv \
     || (mkdir -p /app/venv/bin \
         && ln -sf "$(readlink -f "$(command -v python3 || command -v python)")" /app/venv/bin/python \
         && printf 'home = /usr/bin\ninclude-system-site-packages = false\n' > /app/venv/pyvenv.cfg)) \
 && /app/venv/bin/python -c "import sys; print(sys.executable, sys.version)"

# Application source (pacu, setup.py, ...). Only build inputs are present thanks to .dockerignore.
COPY . /app/

# Install pacu and its Python dependencies into a self-contained target directory,
# plus the AWS CLI as in the original image. Never install into the base image layout.
RUN python -m pip install --no-cache-dir --upgrade pip setuptools wheel \
 && python -m pip install --no-cache-dir --target=/app/site-packages . \
 && python -m pip install --no-cache-dir --target=/app/site-packages awscli \
 && test -f /app/site-packages/pacu/dg_bootstrap.py \
 && test -f /app/site-packages/pacu/__main__.py

# Collect the native shared libraries the C extensions link against at runtime so they
# can be copied into the distroless runtime stage (same Wolfi/glibc ABI).
RUN mkdir -p /app/libs \
 && for name in libjq.so.1 libonig.so.5 libreadline.so.8 libncursesw.so.6; do \
        found="$(find /usr/lib /lib -maxdepth 3 -name "${name}*" 2>/dev/null | head -n 1)"; \
        if [ -z "$found" ]; then \
            stem="${name%%.so*}"; \
            found="$(find /usr/lib /lib -maxdepth 3 -name "${stem}.so*" 2>/dev/null | head -n 1)"; \
        fi; \
        if [ -n "$found" ]; then \
            cp -L "$found" "/app/libs/${name}" && echo "copied ${name} <- ${found}"; \
        else \
            echo "WARN: ${name} not found in builder"; \
        fi; \
    done \
 && ls -l /app/libs

# ---------- Runtime (distroless, Chainguard) ----------
FROM cgr.dev/chainguard/python:latest AS runtime

LABEL org.opencontainers.image.title="pacu" \
      org.opencontainers.image.description="Pacu AWS exploitation framework (shell-less distroless CLI)" \
      org.opencontainers.image.source="https://github.com/RhinoSecurityLabs/pacu" \
      pacu.version="1.7.0" \
      maintainer="Rhino Assessment Team <pacu@rhinosecuritylabs.com>"

WORKDIR /app

# Non-secret runtime configuration only. Session SQLite/readline state lives under /tmp,
# which the orchestrator mounts as a writable tmpfs for the non-root user.
ENV HOME=/tmp \
    TMPDIR=/tmp \
    XDG_CACHE_HOME=/tmp/.cache \
    XDG_CONFIG_HOME=/tmp/.config \
    XDG_DATA_HOME=/tmp/.local/share \
    PYTHONPATH=/app/site-packages \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    AWS_EC2_METADATA_DISABLED=true \
    AWS_DEFAULT_REGION=us-east-1 \
    AWS_REGION=us-east-1 \
    TERM=xterm \
    LD_LIBRARY_PATH=/app/libs \
    PATH=/app/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

COPY --from=builder --chown=65532:65532 /app/venv /app/venv
COPY --from=builder --chown=65532:65532 /app/site-packages /app/site-packages
COPY --from=builder --chown=65532:65532 /app/libs /app/libs

USER 65532:65532

ENTRYPOINT ["/app/venv/bin/python", "/app/site-packages/pacu/dg_bootstrap.py"]
