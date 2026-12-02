FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml ./
COPY src/ ./src/
RUN python -m pip install --no-cache-dir . \
    && groupadd --gid 10001 sentinel \
    && useradd --uid 10001 --gid 10001 --no-create-home sentinel \
    && install -d -o sentinel -g sentinel /app/data /app/data/cache /app/artifacts
USER sentinel
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "sbom_sentinel.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
