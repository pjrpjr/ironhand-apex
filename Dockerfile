FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY ironhand_apex ./ironhand_apex
COPY README.md SKILL.md llms.txt server.json ./

ENV PYTHONUNBUFFERED=1
ENV IRONHAND_PUBLIC_URL=https://ironhand-apex.onrender.com

EXPOSE 18906

CMD ["python3", "-m", "ironhand_apex.ironhand_daemon", "--host", "0.0.0.0", "--interval-sec", "1800"]
