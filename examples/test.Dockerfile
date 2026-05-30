FROM ubuntu:20.04

RUN apt-get update && apt-get install -y \
    openssl \
    bash \
    && rm -rf /var/lib/apt/lists/*

RUN echo "AWS_SECRET_ACCESS_KEY=secret123" > /root/.env
RUN echo "password=test123" > /app/config.txt

COPY . /app

EXPOSE 22 6379

CMD ["/bin/bash"]
