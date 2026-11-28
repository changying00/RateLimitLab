FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

EXPOSE 8000

# 必须是单 worker：限流计数存在进程内存里，多 worker 会各算各的，规则就废了。
# 并发能力靠线程（--threads）补，够压测用。
CMD ["gunicorn", "-w", "1", "--threads", "16", \
     "-b", "0.0.0.0:8000", "--access-logfile", "-", \
     "--timeout", "60", "app:app"]
