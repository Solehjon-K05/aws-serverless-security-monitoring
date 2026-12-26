
import json
import logging
import base64
from datetime import datetime, timezone

logger = logging.getLogger()
logger.setLevel(logging.INFO)

SUSPICIOUS_PATHS = (
    "/admin",
    "/.env",
    "/wp-admin",
    "/wp-login.php",
    "/phpmyadmin",
    "/manager/html",
    "/.git",
    "/etc/passwd"
)


def response(status_code, data):
    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json"
        },
        "body": json.dumps(data)
    }


def lambda_handler(event, context):

    if not isinstance(event, dict):
        return response(400, {"error": "Invalid event format"})

    request_context = event.get("requestContext", {})
    is_api_request = "requestContext" in event

    if is_api_request:
        try:
            body = event.get("body") or "{}"

            if event.get("isBase64Encoded"):
                body = base64.b64decode(body).decode("utf-8")

            data = json.loads(body) if isinstance(body, str) else body

        except (ValueError, TypeError):
            return response(400, {"error": "Invalid JSON body"})

    else:
        data = event

    if not isinstance(data, dict):
        return response(400, {"error": "Invalid event format"})

    if is_api_request:
        source_ip = str(
            request_context.get("http", {}).get(
                "sourceIp",
                request_context.get("identity", {}).get(
                    "sourceIp", "unknown"
                )
            )
        )
    else:
        source_ip = str(data.get("ip", "unknown"))

    event_type = str(
        data.get("event_type", data.get("event", "unknown"))
    ).lower()

    path = str(data.get("path", "")).lower()

    failed_attempts = data.get("failed_attempts", 0)

    if type(failed_attempts) is not int or failed_attempts < 0:
        return response(400, {
            "error": "Invalid failed_attempts value"
        })

    severity = "LOW"
    score = 0
    threat = "Normal or unclassified activity"

    if failed_attempts >= 10:
        severity = "CRITICAL"
        score = 100
        threat = "Possible brute-force attack"

    elif failed_attempts >= 5:
        severity = "HIGH"
        score = 80
        threat = "Repeated authentication failures"

    elif any(
        path.startswith(p) for p in SUSPICIOUS_PATHS
    ):
        severity = "HIGH"
        score = 75
        threat = "Suspicious endpoint probing"

    elif event_type == "failed_login":
        severity = "MEDIUM"
        score = 40
        threat = "Failed authentication attempt"

    result = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": source_ip,
        "event_type": event_type,
        "severity": severity,
        "risk_score": score,
        "threat": threat
    }

    logger.info(json.dumps(result))

    if is_api_request:
        return response(200, result)

    return result
