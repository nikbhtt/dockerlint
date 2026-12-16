FROM python:latest
ARG DB_PASSWORD
ENV API_KEY=sk-live1234567890abcdefghij
RUN apt-get update
RUN apt-get install -y curl && curl -fsSL https://example.com/install.sh | bash
RUN chmod -R 777 /app
ADD https://example.com/tool.tar.gz /opt/
EXPOSE 22 8000
COPY . /app
CMD ["python", "app.py"]
