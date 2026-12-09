FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir flask==3.1.*
COPY app.py .
RUN mkdir -p docs && echo "Welcome to Tiny Shop. This is a public note." > docs/welcome.txt
USER nobody
EXPOSE 5000
CMD ["python", "app.py"]
