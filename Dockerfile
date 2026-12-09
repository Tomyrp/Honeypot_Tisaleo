FROM python:3.11-slim

WORKDIR /code

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && adduser --disabled-password --gecos "" --uid 10001 honeypot_user

COPY . .
RUN chown -R honeypot_user:honeypot_user /code

USER honeypot_user

EXPOSE 8000 8501
