FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r aegis && useradd -r -g aegis -u 10001 aegis

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY services ./services

RUN pip install --no-cache-dir ".[fastapi,flask,distributed]"

USER 10001:10001
EXPOSE 8000

CMD ["uvicorn", "services.entry:app", "--host", "0.0.0.0", "--port", "8000"]
