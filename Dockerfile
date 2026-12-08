# Test/demo image. Everything is COPYed in: no host folder is ever mounted, so nothing
# inside the container can change files on your machine.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

RUN useradd --uid 10001 --create-home runner
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY tests ./tests
COPY scripts ./scripts
COPY docs ./docs
COPY action.yml action_entry.py ./
USER runner

CMD ["python", "-m", "unittest", "discover", "-s", "tests", "-v"]
