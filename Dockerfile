# Build
FROM golang:1.24 as build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /out/capi-tokenizer main.go

# Runtime
FROM gcr.io/distroless/static:nonroot
WORKDIR /
COPY --from=build /out/capi-tokenizer /capi-tokenizer
USER nonroot:nonroot
ENTRYPOINT ["/capi-tokenizer"]
