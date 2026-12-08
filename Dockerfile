# The gateway is built from the Go standard library alone, so its build
# downloads no module.
FROM golang:1.27.3@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e AS build
WORKDIR /src
COPY go.mod *.go ./
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /via-maris .

# `via-maris recheck` lists locked versions with OSV-Scanner. Its modules are
# checked against the Go checksum database as they download.
FROM golang:1.27.3@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e AS osv-scanner
RUN CGO_ENABLED=0 GOBIN=/out go install -trimpath -ldflags="-s -w" github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.7.0

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /via-maris /via-maris
COPY --from=osv-scanner /out/osv-scanner /osv-scanner
USER 65532:65532
EXPOSE 8480 8443 3128 9128
ENTRYPOINT ["/via-maris"]
CMD ["/etc/via-maris/config.json"]
