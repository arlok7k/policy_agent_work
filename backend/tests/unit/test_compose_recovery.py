"""Long-lived services recover without retrying one-shot jobs or HTTP publication."""

from pathlib import Path

import yaml

from app.core.pb2_config import load_pb2_settings
from app.jobs.celery_app import create_celery


def test_long_running_compose_services_restart_but_migration_and_smoke_do_not() -> None:
    config = yaml.safe_load(Path("infra/docker-compose.yml").read_text(encoding="utf-8"))
    services = config["services"]
    for name in (
        "postgres",
        "redis-broker",
        "redis-cache",
        "backend",
        "celery-worker",
        "celery-beat",
        "nginx",
    ):
        assert services[name]["restart"] == "unless-stopped", name
    assert services["migrate"]["restart"] == "no"
    assert services["playwright"].get("restart", "no") == "no"


def test_celery_consumers_reconnect_without_retrying_publications() -> None:
    celery = create_celery(load_pb2_settings())
    try:
        assert celery.conf.broker_connection_retry is True
        assert celery.conf.broker_connection_retry_on_startup is True
        assert celery.conf.broker_connection_max_retries is None
        assert celery.conf.task_publish_retry is False
    finally:
        celery.close()
