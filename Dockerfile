FROM node:22-alpine AS build
WORKDIR /app
COPY package*.json ./
COPY web/package*.json ./web/
RUN npm ci && npm --prefix web ci
COPY tsconfig.json ./
COPY src ./src
COPY web ./web
RUN npm run build && npm prune --omit=dev

FROM node:22-alpine
# git: Argus clones the repos it watches and replays their lockfile history
# corepack: pnpm and yarn for admin mode, at the version each repo pins
RUN apk add --no-cache git && corepack enable pnpm yarn
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY --from=build /app/web/dist ./web/dist
COPY package.json ./
COPY deploy ./deploy
# clones and the SQLite fallback live in folders the unprivileged user owns
RUN mkdir -p .argus-repos data && chown node:node .argus-repos data
ENV ARGUS_DB=/app/data/argus.sqlite
USER node
EXPOSE 3000
CMD ["node", "dist/main.js"]
