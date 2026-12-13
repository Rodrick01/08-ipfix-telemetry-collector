FROM golang:1.25-alpine AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o ipfix-collector ./cmd/ipfix-collector

FROM alpine:3.22
RUN adduser -D -u 10001 collector
USER collector
COPY --from=builder /app/ipfix-collector /usr/local/bin/ipfix-collector

EXPOSE 4739/udp
EXPOSE 2112

ENTRYPOINT ["ipfix-collector"]
