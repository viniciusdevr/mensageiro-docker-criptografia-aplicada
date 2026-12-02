FROM python:3.12-slim
RUN useradd -u 10001 -m servidor && mkdir /dados && chown servidor:servidor /dados && chmod 700 /dados
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py inspecionar.py ./
USER servidor
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["gunicorn", "-b", "0.0.0.0:5000", "-w", "1", "--threads", "4", "--worker-tmp-dir", "/tmp", "app:app"]
