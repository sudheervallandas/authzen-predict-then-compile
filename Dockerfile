FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    AUTHZEN_MODE=agent

WORKDIR /app

RUN pip install --no-cache-dir "predict-then-compile==2.4.0"

COPY authzen_pdp ./authzen_pdp

RUN useradd --system --no-create-home pdp
USER pdp

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('PORT', '8080') + '/healthz', timeout=2)"

CMD ["python", "-m", "authzen_pdp"]
