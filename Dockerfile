# Panel + proceso en segundo plano sobre la imagen oficial de parsedmarc (versión fijada)
FROM ghcr.io/domainaware/parsedmarc:11.3.0

USER root
RUN pip install --no-cache-dir \
      fastapi==0.115.6 \
      uvicorn==0.34.0 \
      jinja2==3.1.5 \
      python-multipart==0.0.20 \
      itsdangerous==2.2.0 \
      tzdata==2025.1 \
      fpdf2==2.8.3 \
 && mkdir -p /data && chown parsedmarc:parsedmarc /data

WORKDIR /opt/dmarc-msp
COPY app ./app
USER parsedmarc
ENTRYPOINT []
CMD ["uvicorn", "app.web:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers"]
