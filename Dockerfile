FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY aegis ./aegis
COPY demo ./demo

# Demo credentials can be overridden via env vars.
ENV AEGIS_DEMO_USER=testing@123567
ENV AEGIS_DEMO_PASSWORD=ASBNHF
ENV PORT=8788

EXPOSE 8788

CMD ["sh", "-c", "python -m aegis dashboard --demo-db demo/demo.db --read-only --auth-user \"$AEGIS_DEMO_USER\" --auth-password \"$AEGIS_DEMO_PASSWORD\" --host 0.0.0.0 --port ${PORT:-8788}"]
