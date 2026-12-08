FROM python:3.12-alpine3.24

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN apk upgrade --no-cache

COPY requirements.txt .

RUN python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip install --no-cache-dir -r requirements.txt

RUN addgroup -S appgroup \
    && adduser -S -G appgroup appuser

COPY app.py .

USER appuser

EXPOSE 5000

CMD ["python", "app.py"]