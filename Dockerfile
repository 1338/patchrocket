FROM node:24-bookworm-slim AS frontend
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci
COPY vite.config.js ./
COPY frontend/ ./frontend/
COPY public/auth.css public/dashboard.css ./public/
RUN npm run build

FROM rust:1.93.1-bookworm AS backend
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY rust/ ./rust/
COPY bin/host-inventory ./bin/host-inventory
COPY resources/vm-packages/apt.sh resources/vm-packages/dnf-plan.py ./resources/vm-packages/
COPY resources/monitoring/grafana-operations.json ./resources/monitoring/grafana-operations.json
ARG PATCHROCKET_BUILD_REVISION
RUN PATCHROCKET_BUILD_REVISION="$PATCHROCKET_BUILD_REVISION" cargo build --locked --release

FROM docker.io/library/docker:29.9.3-cli@sha256:5a7af0dcb0e46c803efe9b45371dd21cb500e5b4453250394ac6f06d49b6e6f1 AS docker-cli
FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS scanner
FROM registry.k8s.io/kubectl:v1.37.3@sha256:82f06779a0dcd86225ffdb96c005418b9716093a39907a5ecf686d7a22e6b788 AS kustomize

FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS tool-download
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl

FROM tool-download AS helm
ARG TARGETARCH
RUN case "$TARGETARCH" in \
        amd64) checksum=6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656 ;; \
        arm64) checksum=4df87b2eb63600185b960efb3eb16524e4cc50a0165555943639fae4ca462637 ;; \
        *) echo "Unsupported Helm architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && curl --fail --silent --show-error --location \
        "https://get.helm.sh/helm-v4.3.3-linux-$TARGETARCH.tar.gz" -o /tmp/helm.tar.gz \
    && printf '%s  /tmp/helm.tar.gz\n' "$checksum" | sha256sum --check \
    && tar -xzf /tmp/helm.tar.gz -C /tmp "linux-$TARGETARCH/helm" \
    && install "/tmp/linux-$TARGETARCH/helm" /usr/local/bin/helm

FROM tool-download AS kustomize-cli
ARG TARGETARCH
RUN case "$TARGETARCH" in \
        amd64) checksum=029a7f0f4e1932c52a0476cf02a0fd855c0bb85694b82c338fc648dcb53a819d ;; \
        arm64) checksum=0953ea3e476f66d6ddfcd911d750f5167b9365aa9491b2326398e289fef2c142 ;; \
        *) echo "Unsupported Kustomize architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && curl --fail --silent --show-error --location \
        "https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize/v5.8.1/kustomize_v5.8.1_linux_$TARGETARCH.tar.gz" -o /tmp/kustomize.tar.gz \
    && printf '%s  /tmp/kustomize.tar.gz\n' "$checksum" | sha256sum --check \
    && tar -xzf /tmp/kustomize.tar.gz -C /tmp kustomize \
    && install /tmp/kustomize /usr/local/bin/kustomize

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git libsqlite3-0 libssl3 openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 patchrocket \
    && useradd --system --uid 10001 --gid patchrocket --create-home patchrocket \
    && install -d -o patchrocket -g patchrocket -m 0700 /app/var
WORKDIR /app
COPY --from=backend /build/target/release/patchrocket /usr/local/bin/patchrocket
COPY --from=scanner /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=kustomize /bin/kubectl /usr/local/bin/kubectl
COPY --from=kustomize-cli /usr/local/bin/kustomize /usr/local/bin/kustomize
COPY --from=helm /usr/local/bin/helm /usr/local/bin/helm
COPY --from=frontend /build/public/ui ./public/ui/
COPY public/auth.css public/dashboard.css public/favicon.ico ./public/
USER patchrocket
ENTRYPOINT ["patchrocket"]
CMD ["serve"]
