FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY aegis ./aegis
COPY demo ./demo

# Credentials (override in Render env vars)
ENV AEGIS_ADMIN_USER=testing@123567
ENV AEGIS_ADMIN_PASSWORD=ASBNHF
ENV AEGIS_VIEWER_USER=viewer
ENV AEGIS_VIEWER_PASSWORD=viewer123
# Set to 1 to disable scan launch (viewer-only demo mode). Updated.
ENV AEGIS_READ_ONLY=0
ENV PORT=8788

EXPOSE 8788

CMD ["sh", "-c", "if [ \"$AEGIS_READ_ONLY\" = \"1\" ]; then RO='--read-only'; LAUNCH=''; else RO=''; LAUNCH='--allow-launch --allow-public-launch'; fi; python -m aegis dashboard --db demo/demo.db $RO $LAUNCH --admin-user \"$AEGIS_ADMIN_USER\" --admin-password \"$AEGIS_ADMIN_PASSWORD\" --viewer-user \"$AEGIS_VIEWER_USER\" --viewer-password \"$AEGIS_VIEWER_PASSWORD\" --host 0.0.0.0 --port ${PORT:-8788}"]
