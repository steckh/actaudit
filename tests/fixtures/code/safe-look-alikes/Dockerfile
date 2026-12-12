# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base
ARG VERSION=1.0
RUN --mount=type=secret,id=pip_token PIP_TOKEN=$(cat /run/secrets/pip_token) pip install private-package
RUN useradd -r app
USER app
