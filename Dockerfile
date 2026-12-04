FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG BUILD_VERSION=development
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-X main.build=${BUILD_VERSION}" -o /cloud-shield ./cmd/cloud-shield

FROM alpine:3.23
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=build /cloud-shield /usr/local/bin/cloud-shield
COPY policies/ /app/policies/
ENV HOST=0.0.0.0 PORT=8080
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["cloud-shield"]
