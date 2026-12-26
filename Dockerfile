# === Build stage: Install system packages and dependencies ===
FROM dhi.io/node:26.15.1-debian13-dev@sha256:ccd41e196d97e7240b33b7c1cb99ffa239da64172c71170637927d558893725f AS builder

WORKDIR /usr/src/app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    whois \
    netbase \
    dumb-init \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /staging/libs && \
    cp /usr/lib/*-linux-gnu/libidn2.so.* /staging/libs/ && \
    cp /usr/lib/*-linux-gnu/libunistring.so.* /staging/libs/

# Install npm dependencies (including devDependencies for CSS compilation)
COPY package*.json ./
RUN npm ci

# Copy app code and compile static Tailwind CSS v4 bundle
COPY . .
RUN npm run build:css && \
    npm prune --omit=dev && \
    npm cache clean --force && \
    rm -rf /usr/src/app/src /usr/src/app/test

# === Final stage: Minimal runtime image ===
FROM dhi.io/node:26.15.1-debian13@sha256:87cb15582899ad05dd4b3bccfffbbe6e95df242a97b4df87ffd41c19048633b5

ENV NODE_ENV=production
ENV PATH=/app/node_modules/.bin:$PATH

WORKDIR /app

# Copy dumb-init
COPY --from=builder /usr/bin/dumb-init /usr/bin/dumb-init

# Copy whois binary
COPY --from=builder /usr/bin/whois /usr/bin/whois

# Copy the staged libraries to the system library path
COPY --from=builder /staging/libs/ /usr/lib/

# Copy netbase files
COPY --from=builder /etc/protocols /etc/protocols
COPY --from=builder /etc/services /etc/services

# Copy application
COPY --from=builder --chown=node:node /usr/src/app /app

EXPOSE 3000

ENTRYPOINT ["/usr/bin/dumb-init", "--"]
CMD ["node", "server.js"]
