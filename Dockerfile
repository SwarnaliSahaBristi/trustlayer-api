# ==============================================================================
# Stage 1: Build Stage (Install all deps, generate Prisma Client & compile TS)
# ==============================================================================
FROM node:22-alpine AS builder

WORKDIR /app

# Required for Prisma & native modules on Alpine
RUN apk add --no-cache openssl

COPY package.json package-lock.json ./
COPY prisma ./prisma/
COPY prisma7.config.ts ./

RUN npm ci

COPY tsconfig.json tsconfig.build.json nest-cli.json ./
COPY src ./src/

# Generate Prisma 7 Client into src/generated/prisma and compile NestJS to dist/
RUN npx prisma generate --schema=prisma/schema.prisma && npm run build

# Strip devDependencies for lean production node_modules
RUN npm prune --omit=dev

# ==============================================================================
# Stage 2: Production Runtime Image (Non-root hardened container)
# ==============================================================================
FROM node:22-alpine AS runner

WORKDIR /app

RUN apk add --no-cache openssl curl

ENV NODE_ENV=production
ENV PORT=3000

COPY --from=builder --chown=node:node /app/package.json ./
COPY --from=builder --chown=node:node /app/node_modules ./node_modules
COPY --from=builder --chown=node:node /app/dist ./dist
COPY --from=builder --chown=node:node /app/prisma ./prisma
COPY --from=builder --chown=node:node /app/prisma7.config.ts ./

USER node

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -f http://localhost:3000/api/v1/health || exit 1

CMD ["node", "dist/main.js"]
