FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 脆弱：公開ファイル（webroot）をアプリのイメージに入れ、アプリ（root）が書き込める共有ボリュームとして配信する
COPY webroot /srv/webroot
RUN mkdir -p /srv/webroot/uploads
COPY app/main.py .

EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
