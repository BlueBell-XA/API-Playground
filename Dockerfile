FROM node:24.23.0-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f AS dependencies
WORKDIR /opt/playground
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund \
    && mv node_modules/npm/package.json /tmp/npm-package.json \
    && mv node_modules/npm/LICENSE /tmp/npm-LICENSE \
    && rm -rf node_modules/npm \
    && mkdir node_modules/npm \
    && mv /tmp/npm-package.json node_modules/npm/package.json \
    && mv /tmp/npm-LICENSE node_modules/npm/LICENSE

FROM node:24.23.0-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f

ARG BUILD_REVISION=local
LABEL org.opencontainers.image.title="API Playground" \
      org.opencontainers.image.description="Self-hosted API test endpoint and binary delivery console" \
      org.opencontainers.image.source="https://github.com/BlueBell-XA/API-Playground" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="1.4.0-rc.1" \
      org.opencontainers.image.revision=$BUILD_REVISION
ENV NODE_ENV=production DATA_DIR=/data PLAYGROUND_BUILD=$BUILD_REVISION
WORKDIR /opt/playground
COPY package.json ./
# Node-RED resolves the npm manifest at startup. Palette installation is disabled.
COPY --from=dependencies /opt/playground/node_modules ./node_modules
RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --only-upgrade \
        login passwd libpam-modules libpam-modules-bin libpam-runtime libpam0g libzstd1 zlib1g \
        libc-bin libc6 bsdutils libblkid1 libmount1 libsmartcols1 libuuid1 mount util-linux util-linux-extra \
    && apt-get install -y --no-install-recommends zopfli=1.0.3-1 \
    && rm -rf /var/lib/apt/lists/* /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx \
    && mkdir /data && chown node:node /data && chmod 0700 /data
COPY LICENSE THIRD-PARTY.md ./
COPY src/ ./src/
USER node
EXPOSE 1880 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s \
    CMD ["node", "-e", "fetch('http://127.0.0.1:1880/health').then(r=>{if(!r.ok) process.exit(1)}).catch(()=>process.exit(1))"]
CMD ["node", "src/server.js"]
