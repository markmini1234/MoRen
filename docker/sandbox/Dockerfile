FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        jq \
        unzip \
        openjdk-21-jre-headless \
        mono-runtime \
        mono-utils \
        libmono-system-runtime-serialization4.0-cil \
        libmono-system-xml-linq4.0-cil \
        libmono-system-data4.0-cil \
        libmono-system-net4.0-cil \
        libmono-system-drawing4.0-cil \
        libmono-system-web4.0-cil \
        libmono-system-runtime-caching4.0-cil \
        libmono-microsoft-build-framework4.0-cil \
        libmono-system-management4.0-cil \
        php-cli \
        php-xml \
        php-mbstring \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
    requests \
    httpx \
    pyjwt \
    cryptography \
    Pillow \
    exifread \
    jsbeautifier \
    pyyaml \
    pycryptodome

COPY vendor/ysoserial-all.jar /opt/payload-tools/ysoserial/ysoserial-all.jar
COPY vendor/ysoserial-net.zip /tmp/ysoserial-net.zip
RUN mkdir -p /opt/payload-tools/ysoserial-net \
    && unzip -q /tmp/ysoserial-net.zip -d /opt/payload-tools/ysoserial-net \
    && rm /tmp/ysoserial-net.zip

COPY vendor/phpggc /opt/payload-tools/phpggc
COPY payload_tools/make_pickle.py /opt/payload-tools/make_pickle.py
COPY bin/ysoserial bin/ysoserial-net bin/phpggc bin/pickle-payload /usr/local/bin/
RUN chmod -R a+rX /opt/payload-tools \
    && chmod 0755 /usr/local/bin/ysoserial /usr/local/bin/ysoserial-net /usr/local/bin/phpggc /usr/local/bin/pickle-payload \
    && mkdir -p /workspace \
    && chmod 0777 /workspace

LABEL org.opencontainers.image.title="aipentest-sandbox-payload" \
      org.opencontainers.image.description="Offline payload generation and artifact analysis sandbox (Java/.NET/PHP/Pickle)"

WORKDIR /workspace
