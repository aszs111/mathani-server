FROM node:24-alpine
WORKDIR /app
COPY app.mjs .
ENV NODE_ENV=production DATA_DIR=/data PORT=8080
USER node
EXPOSE 8080
CMD ["node", "--disable-warning=ExperimentalWarning", "app.mjs"]
