"""Kafka and Avro helpers for Tessera indexer event streams."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any


def evolve_record(record: Mapping[str, Any], reader_schema: Mapping[str, Any] | str) -> dict[str, Any]:
    """Apply reader-side Avro defaults and preserve known fields.

    This is a dependency-free testable projection compatible with Confluent-style
    dictionaries and Avro ``record`` schemas.  Kafka clients can call this after
    a Schema Registry resolves the writer/reader schemas.
    """
    if isinstance(reader_schema, str):
        reader_schema = json.loads(reader_schema)
    fields = reader_schema.get("fields", []) if isinstance(reader_schema, Mapping) else []
    evolved: dict[str, Any] = {}
    for field in fields:
        name = field.get("name")
        if name in record:
            evolved[name] = record[name]
        elif "default" in field:
            evolved[name] = field["default"]
    return evolved


class KafkaAvroConsumer:
    """Small Schema-Registry-aware consumer adapter used for SDK testing."""

    def __init__(
        self,
        consumer: Any,
        schema_registry: Any,
        *,
        topic: str,
    ) -> None:
        self.consumer = consumer
        self.schema_registry = schema_registry
        self.topic = topic

    def consume(self, *, timeout: float | None = None) -> Iterable[dict[str, Any]]:
        while True:
            message = self.consumer.poll(timeout=timeout)
            if message is None:
                return
            if hasattr(message, "error") and message.error():
                continue
            value = message.value()
            if isinstance(value, bytes):
                value = json.loads(value.decode("utf-8"))
            if isinstance(value, Mapping):
                yield dict(value)
