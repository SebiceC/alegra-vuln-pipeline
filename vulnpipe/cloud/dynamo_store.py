"""`StateStore` sobre DynamoDB (G1): el mismo contrato que `SqliteStore`.

Un solo ítem por grupo (`pk = group#<id>`) con el `GroupState` en JSON, y un ítem por metadato
(`pk = meta#<clave>`). Escribir el estado entero de una vez mantiene la misma semántica que la
transacción de SQLite: o queda el grupo completo o no queda.
"""

from __future__ import annotations

from typing import Any

from vulnpipe.models import GroupState

_GROUP, _META = "group#", "meta#"


class DynamoStore:
    def __init__(self, table_name: str, client: Any | None = None) -> None:
        if client is None:
            import boto3  # incluido en el runtime de Lambda

            client = boto3.client("dynamodb")
        self._db, self.table = client, table_name

    def get(self, group_id: str) -> GroupState | None:
        item = self._db.get_item(TableName=self.table, Key={"pk": {"S": _GROUP + group_id}}, ConsistentRead=True)
        data = item.get("Item", {}).get("data", {}).get("S")
        return GroupState.model_validate_json(data) if data else None

    def put(self, state: GroupState) -> None:
        self._db.put_item(
            TableName=self.table,
            Item={"pk": {"S": _GROUP + state.group_id}, "data": {"S": state.model_dump_json()}},
        )

    def all(self) -> list[GroupState]:
        states: list[GroupState] = []
        kwargs: dict[str, Any] = {
            "TableName": self.table,
            "FilterExpression": "begins_with(pk, :p)",
            "ExpressionAttributeValues": {":p": {"S": _GROUP}},
            "ConsistentRead": True,
        }
        while True:
            page = self._db.scan(**kwargs)
            states += [GroupState.model_validate_json(i["data"]["S"]) for i in page.get("Items", [])]
            if "LastEvaluatedKey" not in page:
                break
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
        return sorted(states, key=lambda s: s.group_id)

    def get_meta(self, key: str) -> str | None:
        item = self._db.get_item(TableName=self.table, Key={"pk": {"S": _META + key}}, ConsistentRead=True)
        return item.get("Item", {}).get("value", {}).get("S")

    def put_meta(self, key: str, value: str) -> None:
        self._db.put_item(TableName=self.table, Item={"pk": {"S": _META + key}, "value": {"S": value}})

    def close(self) -> None:  # mismo contrato que SqliteStore
        pass


class LockBusy(RuntimeError):
    """Otra ejecución tiene el candado: Step Functions reintenta con backoff."""


class StoreLock:
    """Candado de una sola escritura a la vez sobre estado + ledger (exclusión mutua entre ejecuciones).

    El estado (DynamoDB) y el ledger (S3) no se escriben en una sola transacción: sin este
    candado, dos ejecuciones simultáneas podrían intercalar escrituras y dejar transiciones de
    estado sin su entrada en el ledger. Con el candado, cada paso es atómico respecto de los demás.
    Se libera escribiendo `expires = 0` (no hace falta `DeleteItem`, que el boundary no permite).
    El vencimiento evita que una Lambda que murió a mitad deje el candado tomado para siempre.
    """

    def __init__(self, store: DynamoStore, name: str, owner: str, *, ttl_seconds: int = 300) -> None:
        self.store, self.key, self.owner, self.ttl = store, f"lock#{name}", owner, ttl_seconds

    def __enter__(self) -> StoreLock:
        import time

        now = int(time.time())
        try:
            self.store._db.put_item(
                TableName=self.store.table,
                Item={
                    "pk": {"S": self.key},
                    "owner": {"S": self.owner},
                    "expires": {"N": str(now + self.ttl)},
                },
                ConditionExpression="attribute_not_exists(pk) OR expires < :now",
                ExpressionAttributeValues={":now": {"N": str(now)}},
            )
        except Exception as exc:
            if getattr(exc, "response", {}).get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                raise LockBusy(f"{self.key} tomado por otra ejecución") from exc
            raise
        return self

    def __exit__(self, *exc_info: object) -> None:
        try:
            self.store._db.put_item(
                TableName=self.store.table,
                Item={"pk": {"S": self.key}, "owner": {"S": self.owner}, "expires": {"N": "0"}},
                ConditionExpression="#o = :me",
                ExpressionAttributeNames={"#o": "owner"},
                ExpressionAttributeValues={":me": {"S": self.owner}},
            )
        except Exception as exc:  # si venció y otro lo tomó, no se le quita
            if getattr(exc, "response", {}).get("Error", {}).get("Code") != "ConditionalCheckFailedException":
                raise
