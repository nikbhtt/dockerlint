# syntax=docker/dockerfile:1
FROM python:3.12-slim@sha256:0f5c4b0a3b9c3f4e9d2a1b0c8e7f6a5d4c3b2a1908f7e6d5c4b3a2918f7e6d5c AS build
WORKDIR /src
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.12-slim@sha256:0f5c4b0a3b9c3f4e9d2a1b0c8e7f6a5d4c3b2a1908f7e6d5c4b3a2918f7e6d5c
RUN apt-get update && apt-get install -y --no-install-recommends tini \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 app
COPY --from=build /install /usr/local
COPY --chown=app:app app.py /home/app/
USER app
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
EXPOSE 8000
ENTRYPOINT ["tini", "--"]
CMD ["python", "/home/app/app.py"]
