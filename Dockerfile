# Wi-Fi BuildSmith Alert — no npm dependencies, so the image is just Node + source.
FROM node:22-alpine
ENV NODE_ENV=production PORT=8080 DB_PATH=/data/bsa.sqlite
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY public ./public
COPY bridge ./bridge
RUN mkdir -p /data && chown -R node:node /data
USER node
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/api/health >/dev/null || exit 1
CMD ["node", "--disable-warning=ExperimentalWarning", "src/server.js"]
