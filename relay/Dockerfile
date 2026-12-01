FROM python:3.13-slim
WORKDIR /app
COPY relay/requirements.txt /app/relay/requirements.txt
RUN pip install --no-cache-dir -r relay/requirements.txt && useradd --uid 10001 --create-home relay && mkdir /data && chown relay:relay /data
COPY relay /app/relay
USER relay
EXPOSE 8080
CMD ["python", "-m", "relay.server", "serve"]
