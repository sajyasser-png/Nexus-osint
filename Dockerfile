FROM node:22-bookworm-slim

WORKDIR /app/nexus-osint

RUN apt-get update -y && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    openssl \
  && rm -rf /var/lib/apt/lists/*

COPY package*.json ./
RUN npm install -g tsx typescript vite pm2 --no-audit --no-fund \
  && npm install --no-audit --no-fund

COPY . .

ENV PORT=3000
ENV HOST=0.0.0.0
ENV APP_URL=http://localhost:3000
ENV NEXUS_ENABLE_LOCAL_DEVICE_TOOLS=auto

EXPOSE 3000

CMD ["npx", "tsx", "server.ts"]
