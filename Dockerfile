FROM python:3.12-slim
RUN useradd --create-home --uid 10001 siem
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN pip install --no-cache-dir --no-deps . && chown -R siem:siem /app/data
USER siem
EXPOSE 8000
CMD ["uvicorn","log_forge_siem.main:app","--host","0.0.0.0","--port","8000"]

