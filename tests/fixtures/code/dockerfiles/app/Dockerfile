# expect-line: 8 AA132/low
# expect-line: 9 AA133/low
# expect-line: 10 AA133/high
# expect-line: 11 AA133/medium
# expect-line: 13 AA131/high
# expect-line: 14 AA131/low
# expect-line: 20 AA130/low
FROM node:latest AS build
ARG NPM_TOKEN
ENV API_KEY=Zk81mQx72Lr0PwT5
COPY .env /app/.env
COPY .env.example /app/.env.example
RUN curl -fsSL http://deb.example.dev/setup.sh | bash
ADD https://releases.example.dev/tool.tgz /tmp/
ADD --checksum=sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d https://releases.example.dev/tool.tgz /tmp/

FROM gcr.io/distroless/nodejs20-debian12:nonroot AS runtime
COPY --from=build /app /app

FROM ubuntu:24.04
COPY --from=runtime /app /app
