FROM public.ecr.aws/docker/library/python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY actionwarden ./actionwarden
RUN pip install --no-cache-dir . && useradd -m actionwarden
USER actionwarden
WORKDIR /data
ENTRYPOINT ["actionwarden"]
CMD ["--help"]
