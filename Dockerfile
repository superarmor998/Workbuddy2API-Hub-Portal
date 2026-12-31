FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY run.py VERSION /app/
COPY wbportal /app/wbportal

RUN mkdir -p /data && chmod 777 /data

# 门户默认监听 8090；config.json 以只读挂载方式提供：
#   -v $PWD/config.json:/app/config.json:ro
EXPOSE 8090

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8090/api/health', timeout=3).status == 200 else 1)"]

ENTRYPOINT ["python", "/app/run.py", "--config", "/app/config.json"]