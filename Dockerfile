FROM --platform=linux/arm64 python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

# Minimal, pinned-enough set to match the single-file app
RUN pip install --no-cache-dir fastapi==0.112.2 uvicorn==0.30.6 \
    sqlalchemy==2.0.31 "passlib[bcrypt]==1.7.4" PyJWT==2.9.0 \
    pydantic==2.8.2 redis==5.0.8 python-multipart==0.0.9 celery==5.4.0

COPY app.py ./app.py
RUN mkdir -p /data
EXPOSE 5002
CMD ["sh","-c","uvicorn app:app --host 0.0.0.0 --port ${PORT_API:-5002}"]
