FROM python:3.12-slim AS base
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir -e .
COPY configs ./configs
EXPOSE 8000
CMD ["python", "-m", "athena_ir.demo", "--serve"]
