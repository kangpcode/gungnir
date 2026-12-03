# syntax=docker/dockerfile:1
FROM rust:1.83-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM scratch
COPY --from=build /src/target/release/gungnir /gungnir
COPY examples/Gungnirfile.docker /etc/gungnir/Gungnirfile
COPY examples/www /srv/www
EXPOSE 80 443 9180
STOPSIGNAL SIGTERM
ENTRYPOINT ["/gungnir"]
CMD ["run", "-c", "/etc/gungnir/Gungnirfile"]
