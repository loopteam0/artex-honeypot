FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /artex-honeypot .

# No shell, no package manager, no root: if the honeypot is ever compromised
# there is nothing in the image to work with.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /artex-honeypot /artex-honeypot
USER 65532:65532
VOLUME /data
ENTRYPOINT ["/artex-honeypot"]
CMD ["serve", "-data", "/data"]
