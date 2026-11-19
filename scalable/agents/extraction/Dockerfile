FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        binwalk squashfs-tools cpio p7zip-full curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# sasquatch: handles the "non-standard signature" SquashFS variant common on
# Broadcom/Linksys-style firmware (old TRX images, e.g. DVRF). Standard
# squashfs-tools silently can't extract it. Prebuilt .deb — confirmed
# working; building from source (git clone + make) was tried and failed.
RUN curl -fL -o /tmp/sasquatch.deb \
        "https://github.com/onekey-sec/sasquatch/releases/download/sasquatch-v4.5.1-6/sasquatch_1.0_$(dpkg --print-architecture).deb" \
    && dpkg -i /tmp/sasquatch.deb \
    && rm /tmp/sasquatch.deb

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY server.py .

ENV PORT=8101
EXPOSE 8101
CMD ["python", "server.py"]
