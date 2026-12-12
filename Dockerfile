FROM node:22-alpine
WORKDIR /app
COPY package.json tsconfig.json ./
COPY src ./src
COPY bin ./bin
COPY benchmarks ./benchmarks
EXPOSE 8787
ENTRYPOINT ["node", "bin/mcp-shield.ts"]
CMD ["proxy", "--sse", "--port", "8787"]
