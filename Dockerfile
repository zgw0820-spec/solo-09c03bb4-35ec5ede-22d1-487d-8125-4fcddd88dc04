FROM python:3.11-slim

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY docker ./docker
RUN chmod +x ./docker/entrypoint.sh

# role: old | new | console
ENV DHCP_ROLE=old
EXPOSE 67/udp 68/udp 8000/tcp
ENTRYPOINT ["/srv/docker/entrypoint.sh"]
