FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 層3対策：書き込み先の uploads を公開アセットとは別ツリーに用意し、非 root の所有にする
RUN mkdir -p /srv/uploads \
 && adduser --system --no-create-home --uid 10101 labapp \
 && chown -R labapp /srv/uploads
COPY app/main.py .

# 層3対策：アプリを非 root で実行する
USER labapp

EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
