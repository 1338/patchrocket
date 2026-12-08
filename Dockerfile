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
COPY resources/vm-packages/apt.sh ./resources/vm-packages/apt.sh
RUN cargo build --locked --release

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git libsqlite3-0 libssl3 openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 patchrocket \
    && useradd --system --uid 10001 --gid patchrocket --create-home patchrocket \
    && install -d -o patchrocket -g patchrocket -m 0700 /app/var
WORKDIR /app
COPY --from=backend /build/target/release/patchrocket /usr/local/bin/patchrocket
COPY --from=frontend /build/public/ui ./public/ui/
COPY public/auth.css public/dashboard.css public/favicon.ico ./public/
USER patchrocket
ENTRYPOINT ["patchrocket"]
CMD ["serve"]
