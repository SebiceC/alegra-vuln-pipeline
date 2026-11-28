"""Registra una decisión humana en la nube llamando a la Function URL de avp-decision.

La petición se firma con SigV4 usando TUS credenciales (perfil de AWS): la función toma la
identidad de esa firma, nunca de lo que diga el cuerpo. Sin firma, la URL responde 403.

    python infra/decide.py --url <DecisionFunctionUrl> --group G-1a2496ff --action approve --reason "..."
    python infra/decide.py --url <...> --group G-xxxx --action accept_risk --until 2026-12-31 --reason "..."
    python infra/decide.py --url <...> --unsigned --group G-xxxx --action approve   # demo: debe dar 403
"""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", required=True, help="salida DecisionFunctionUrl del stack avp-app")
    parser.add_argument("--group", required=True)
    parser.add_argument("--action", required=True)
    parser.add_argument("--reason", default="")
    parser.add_argument("--until", help="fecha ISO (accept_risk)")
    parser.add_argument("--evidence", help="sbom:<imagen> o code:<archivo>:<línea>")
    parser.add_argument("--owner", help="assign_owner")
    parser.add_argument("--profile", default=None, help="perfil de AWS (por defecto, AWS_PROFILE)")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--unsigned", action="store_true", help="enviar SIN firma (para demostrar el 403)")
    args = parser.parse_args()

    if not args.url.startswith("https://"):
        parser.error("la URL debe ser https://")
    body = json.dumps(
        {
            k: v
            for k, v in {
                "group_id": args.group,
                "action": args.action,
                "reason": args.reason,
                "until": args.until,
                "evidence": args.evidence,
                "owner": args.owner,
            }.items()
            if v
        }
    ).encode()
    headers = {"content-type": "application/json"}

    if not args.unsigned:
        import boto3
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest

        credentials = boto3.Session(profile_name=args.profile).get_credentials()
        if credentials is None:
            parser.error("no hay credenciales: aws sso login --profile alegra")
        signed = AWSRequest(method="POST", url=args.url, data=body, headers=headers)
        SigV4Auth(credentials.get_frozen_credentials(), "lambda", args.region).add_auth(signed)
        headers = dict(signed.headers)

    request = urllib.request.Request(args.url, data=body, headers=headers, method="POST")  # noqa: S310 (https validado)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            print(response.status, response.read().decode())
            return 0
    except urllib.error.HTTPError as exc:
        print(exc.code, exc.read().decode())
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
