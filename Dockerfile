FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY aegis ./aegis
COPY demo ./demo

# Demo credentials can be overridden via env vars.
# Backward compat: AEGIS_DEMO_USER/PASSWORD maps to admin.
ENV AEGIS_ADMIN_USER=testing@123567
ENV AEGIS_ADMIN_PASSWORD=ASBNHF
ENV AEGIS_VIEWER_USER=viewer
ENV AEGIS_VIEWER_PASSWORD=viewer123
ENV PORT=8788

EXPOSE 8788

CMD ["sh", "-c", "python -m aegis dashboard --demo-db demo/demo.db --read-only --admin-user \"$AEGIS_ADMIN_USER\" --admin-password \"$AEGIS_ADMIN_PASSWORD\" --viewer-user \"$AEGIS_VIEWER_USER\" --viewer-password \"$AEGIS_VIEWER_PASSWORD\" --host 0.0.0.0 --port ${PORT:-8788}"]
