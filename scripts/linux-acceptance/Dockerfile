FROM rust:1.97.0-bookworm

ENV CARGO_TERM_COLOR=never
ENV RUST_BACKTRACE=0

RUN apt-get update \
    && apt-get install --no-install-recommends --yes \
        openssh-client \
        openssh-server \
        python3 \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY . .
RUN cargo build --release

ENTRYPOINT ["/workspace/scripts/linux-acceptance/entrypoint.sh"]
