FROM python:3.13-slim
WORKDIR /app
COPY relay/requirements.txt /app/relay/requirements.txt
RUN pip install --no-cache-dir --no-compile -r relay/requirements.txt && useradd --uid 10001 --no-create-home relay && mkdir /data && chown relay:relay /data
COPY relay/*.py /app/relay/
USER relay
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=6s --start-period=15s --retries=6 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=5).close()"]
CMD ["python", "-m", "relay.server", "serve"]
