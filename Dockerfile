FROM python:3.15-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY companion.py operations.py settings.py custom.py notifications.py worker_schedule.py vault.py vaultctl.py external_api.py automation.py community.py control_access.py identity.py hub.py managed_tls.py platform_ops.py federated.py network_ops.py platform_recovery.py /app/
COPY static /app/static
RUN python -c "from zoneinfo import ZoneInfo; ZoneInfo('America/Chicago')" && mkdir -p /telemetry /cache /rackstation /state /vault-key /tls && touch /telemetry/stat /telemetry/meminfo && chmod 755 /app /telemetry
EXPOSE 8788
USER 99:100
HEALTHCHECK --interval=30s --timeout=6s --start-period=20s CMD ["python","/app/managed_tls.py","probe"]
CMD ["python","/app/companion.py"]
