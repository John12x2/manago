# Stage 1: Build static Svelte/Vite frontend
FROM node:22-alpine AS web-builder

WORKDIR /src

RUN corepack enable && corepack prepare pnpm@12.21.0 --activate

COPY web/package.json web/pnpm-lock.yaml ./web/
RUN pnpm --dir web install --frozen-lockfile

COPY web/ ./web/
RUN pnpm --dir web run build

# Stage 2: Build static Go binary with embedded frontend assets
FROM golang:1.25-alpine AS go-builder

ENV GOTOOLCHAIN=auto \
    CGO_ENABLED=0

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY web/embed.go ./web/embed.go
COPY --from=web-builder /src/web/dist ./web/dist

RUN go build -trimpath -ldflags="-s -w" -o /out/labdeck ./cmd/labdeck

# Stage 3: Minimal non-root distroless runtime
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=go-builder /out/labdeck /usr/local/bin/labdeck

EXPOSE 8080

USER nonroot:nonroot

ENTRYPOINT ["/usr/local/bin/labdeck"]
