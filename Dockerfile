FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY veilsight ./veilsight
RUN pip install --no-cache-dir ".[explain]"
COPY deploy/detect-loop.sh /app/detect-loop.sh
RUN chmod +x /app/detect-loop.sh && useradd -m veilsight
USER veilsight
ENTRYPOINT ["/app/detect-loop.sh"]
