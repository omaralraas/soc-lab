# The lab SOAR + KQL console as a container, so it is always up (restart: unless-stopped).
# The code is mounted from the repo at run time; only the Python dependencies are baked in.
FROM python:3.12-slim
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
ENV PYTHONPATH=/lab SOAR_HOST=0.0.0.0 PYTHONUNBUFFERED=1
WORKDIR /lab
CMD ["python", "-m", "labctl", "soar"]
