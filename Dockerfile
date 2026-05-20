FROM python:3.12-slim
WORKDIR /app
COPY app/ .
RUN pip install --no-cache-dir fastapi uvicorn httpx jinja2
EXPOSE 8080
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]