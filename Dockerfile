# syntax=docker/dockerfile:1
FROM projectdiscovery/nuclei:v3.11.1 AS nuclei

FROM scratch AS templates
ADD https://github.com/projectdiscovery/nuclei-templates.git#v10.5.4 /

# Alpine, to match the C library the nuclei binary is built against.
FROM python:3.12-alpine
RUN apk add --no-cache nmap nmap-scripts tzdata ca-certificates \
 && pip install --no-cache-dir PyYAML==6.0.5
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=templates /http /opt/nuclei-templates/http
COPY --from=templates /ssl /opt/nuclei-templates/ssl
COPY --from=templates /network /opt/nuclei-templates/network
COPY scanner.py guidance.py /app/
COPY tests /app/tests
ENV HOME=/tmp NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Fail the build if a tool can't start or the safety tests don't pass.
RUN nmap --version && nuclei -version && python -m unittest discover -s /app/tests
USER 1000:1000
ENTRYPOINT ["python", "/app/scanner.py"]
CMD ["check"]
