# KyGate Guard: the ML service next to the gateway. It detects; the gateway enforces.
#
#   docker build -t kygate-guard:0.1.2 guard/                          # recognizers only
#   docker build -t kygate-guard:0.1.2-ml --build-arg EXTRAS=ml guard/  # with the ML software
#
# Released images: ghcr.io/kytherion/kygate-guard:VERSION and VERSION-ml, signed.
# The dependencies are the exact versions in requirements.lock (requirements-ml.lock
# with EXTRAS=ml), each checked against its hash; the base image is pinned by digest.
#
# Model packs are never downloaded by the image or at start. Pull them once,
# into a volume or a host directory, and mount it on /models:
#   docker run --rm -v kygate-models:/models kygate-guard:0.1.2-ml models pull            (the default pack)
#   docker run --rm -v kygate-models:/models kygate-guard:0.1.2-ml models pull personal-data   (an add-on)
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ARG EXTRAS=""
RUN useradd --create-home --uid 10002 guard && mkdir /models && chown guard:guard /models
WORKDIR /app
COPY requirements.lock requirements-ml.lock ./
RUN lock=requirements.lock; if [ -n "$EXTRAS" ]; then lock="requirements-$EXTRAS.lock"; fi \
 && pip install --no-cache-dir --require-hashes -r "$lock"
COPY pyproject.toml README.md NOTICE ./
COPY kygate_guard ./kygate_guard
# The Guard itself: its dependencies and build backend are already installed, from the lock.
RUN pip install --no-cache-dir --no-deps --no-build-isolation . && rm -rf /root/.cache build *.egg-info
USER guard
ENV KYGATE_GUARD_MODELS=/models
VOLUME /models
EXPOSE 4002
# "models ..." manages packs; anything else starts the server.
ENTRYPOINT ["/bin/sh", "-c", "if [ \"$1\" = models ]; then exec kygate-guard \"$@\"; else exec kygate-guard --listen 0.0.0.0:4002 \"$@\"; fi", "--"]
