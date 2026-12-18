FROM docker.io/library/golang:1.27.3-alpine@sha256:fa3d596898d9f126af7c01d14ee7597bab3f39cccf392ef36b69fe77cd681f18 AS build
WORKDIR /src
COPY go.mod *.go index.html activity.html ./
COPY web/ ./web/
COPY policy/ ./policy/
COPY skills/ ./skills/
COPY workers/ ./workers/
COPY connectors/ ./connectors/
COPY documents/ ./documents/
COPY research/ ./research/
RUN CGO_ENABLED=0 go build -trimpath -o /continuant . && mkdir -m 0700 /state /tmp-dir

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /continuant /continuant
COPY --from=build --chown=65532:65532 /state /state
COPY --from=build --chown=65532:65532 /tmp-dir /tmp
USER 65532:65532
VOLUME ["/state"]
EXPOSE 8080
ENTRYPOINT ["/continuant"]
CMD ["serve", "-listen", ":8080", "-data", "/state"]
