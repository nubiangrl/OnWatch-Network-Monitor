"""
On Watch Network Monitor
Phase 33.1B - Validation Matrix API

File:
    routes/validation_api.py

Purpose:
    Provide modular Flask API endpoints for the Validation Center without
    requiring changes to app.py.

Endpoints:
    GET  /api/validation
    GET  /api/validation/summary
    GET  /api/validation/modules
    GET  /api/validation/modules/<module_id>
    GET  /api/validation/items
    GET  /api/validation/items/<item_id>
    GET  /api/validation/history
    POST /api/validation/run
    POST /api/validation/run/<item_id>
    POST /api/validation/reset

Integration:
    A later one-file phase will register these routes through the existing
    route registration service.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from flask import Flask, jsonify, request

from services.validation_matrix_service import (
    ValidationCategory,
    ValidationMatrixService,
    ValidationPriority,
    ValidationStatus,
    validation_matrix_service,
)

from services.validation_matrix_orchestrator import (
    ValidationMatrixOrchestrator,
)


LOGGER = logging.getLogger(__name__)

_ROUTE_MARKER = "_validation_matrix_api_registered"


def _json_error(
    message: str,
    status_code: int,
    *,
    details: Optional[Dict[str, Any]] = None,
):
    payload: Dict[str, Any] = {
        "ok": False,
        "error": str(message),
    }

    if details:
        payload["details"] = details

    return jsonify(payload), status_code


def _parse_enum(enum_type, raw_value: Optional[str], field_name: str):
    if raw_value in (None, ""):
        return None

    try:
        return enum_type(str(raw_value).strip().upper())
    except ValueError as exc:
        allowed = [member.value for member in enum_type]
        raise ValueError(
            f"Invalid {field_name} '{raw_value}'. "
            f"Allowed values: {', '.join(allowed)}"
        ) from exc


def _parse_optional_limit(raw_value: Optional[str]) -> Optional[int]:
    if raw_value in (None, ""):
        return None

    try:
        limit = int(raw_value)
    except (TypeError, ValueError) as exc:
        raise ValueError("limit must be an integer") from exc

    if limit < 0:
        raise ValueError("limit cannot be negative")

    if limit > 5000:
        raise ValueError("limit cannot exceed 5000")

    return limit


def _request_json() -> Dict[str, Any]:
    payload = request.get_json(silent=True)

    if payload is None:
        return {}

    if not isinstance(payload, dict):
        raise ValueError("JSON request body must be an object")

    return payload


def register_validation_api_routes(
    app: Flask,
    service: Optional[
        ValidationMatrixService | ValidationMatrixOrchestrator
    ] = None,
) -> None:
    """
    Register Validation Matrix API endpoints on a Flask application.

    This function is idempotent. Calling it more than once for the same Flask
    application will not register duplicate routes.
    """
    if app is None:
        raise ValueError("A Flask application instance is required")

    if getattr(app, _ROUTE_MARKER, False):
        LOGGER.debug("Validation Matrix API routes are already registered")
        return

    validation_service = service or validation_matrix_service

    if not isinstance(
        validation_service,
        (
            ValidationMatrixService,
            ValidationMatrixOrchestrator,
        ),
    ):
        raise TypeError(
            "service must be a ValidationMatrixService or "
            "ValidationMatrixOrchestrator"
        )

    catalog_service = (
        validation_service.matrix_service
        if isinstance(
            validation_service,
            ValidationMatrixOrchestrator,
        )
        else validation_service
    )

    @app.get("/api/validation")
    def validation_dashboard_data():
        return jsonify(
            {
                "ok": True,
                "data": validation_service.dashboard_data(),
            }
        )

    @app.get("/api/validation/summary")
    def validation_summary():
        return jsonify(
            {
                "ok": True,
                "summary": validation_service.summary(),
            }
        )

    @app.get("/api/validation/modules")
    def validation_modules():
        enabled_only = (
            request.args.get("enabled_only", "true").strip().lower()
            not in {"0", "false", "no", "off"}
        )

        return jsonify(
            {
                "ok": True,
                "modules": validation_service.list_modules(
                    enabled_only=enabled_only
                ),
            }
        )

    @app.get("/api/validation/modules/<module_id>")
    def validation_module_detail(module_id: str):
        module = catalog_service.get_module(module_id)        

        if module is None:
            return _json_error(
                f"Unknown validation module: {module_id}",
                404,
            )

        module_items = validation_service.list_items(module_id=module_id)
        module_summary = next(
            (
                summary
                for summary in catalog_service.module_summaries()
                if summary["id"] == module_id
            ),
            None,
        )

        return jsonify(
            {
                "ok": True,
                "module": module.to_dict(),
                "summary": module_summary,
                "items": module_items,
            }
        )

    @app.get("/api/validation/items")
    def validation_items():
        try:
            status = _parse_enum(
                ValidationStatus,
                request.args.get("status"),
                "status",
            )
            category = _parse_enum(
                ValidationCategory,
                request.args.get("category"),
                "category",
            )
            priority = _parse_enum(
                ValidationPriority,
                request.args.get("priority"),
                "priority",
            )
        except ValueError as exc:
            return _json_error(str(exc), 400)

        enabled_only = (
            request.args.get("enabled_only", "true").strip().lower()
            not in {"0", "false", "no", "off"}
        )

        items = validation_service.list_items(
            module_id=request.args.get("module_id") or None,
            status=status,
            category=category,
            priority=priority,
            enabled_only=enabled_only,
        )

        return jsonify(
            {
                "ok": True,
                "count": len(items),
                "items": items,
            }
        )

    @app.get("/api/validation/items/<path:item_id>")
    def validation_item_detail(item_id: str):
        item = validation_service.get_item(item_id)

        if item is None:
            return _json_error(
                f"Unknown validation item: {item_id}",
                404,
            )

        return jsonify(
            {
                "ok": True,
                "item": item.to_dict(),
                "history": validation_service.history(
                    item_id=item_id,
                    limit=100,
                ),
            }
        )

    @app.get("/api/validation/history")
    def validation_history():
        try:
            limit = _parse_optional_limit(request.args.get("limit"))
        except ValueError as exc:
            return _json_error(str(exc), 400)

        history = validation_service.history(
            item_id=request.args.get("item_id") or None,
            module_id=request.args.get("module_id") or None,
            limit=limit,
        )

        return jsonify(
            {
                "ok": True,
                "count": len(history),
                "history": history,
            }
        )

    @app.post("/api/validation/run")
    def validation_run_all():
        try:
            payload = _request_json()
        except ValueError as exc:
            return _json_error(str(exc), 400)

        module_id = payload.get("module_id")

        if module_id:
            module_id = str(module_id).strip()

            if catalog_service.get_module(module_id) is None:
                return _json_error(
                    f"Unknown validation module: {module_id}",
                    404,
                )

        try:
            result = validation_service.run_all(
                module_id=module_id or None
            )
        except Exception as exc:  # noqa: BLE001
            LOGGER.exception("Validation run failed")
            return _json_error(
                "Validation execution failed",
                500,
                details={
                    "exception_type": type(exc).__name__,
                    "message": str(exc),
                },
            )

        return jsonify(
            {
                "ok": True,
                "run": result,
            }
        )

    @app.post("/api/validation/run/<path:item_id>")
    def validation_run_item(item_id: str):
        if validation_service.get_item(item_id) is None:
            return _json_error(
                f"Unknown validation item: {item_id}",
                404,
            )

        try:
            result = validation_service.run_item(item_id)
        except Exception as exc:  # noqa: BLE001
            LOGGER.exception(
                "Validation item execution failed: %s",
                item_id,
            )
            return _json_error(
                "Validation item execution failed",
                500,
                details={
                    "item_id": item_id,
                    "exception_type": type(exc).__name__,
                    "message": str(exc),
                },
            )

        return jsonify(
            {
                "ok": True,
                "item": result,
                "summary": validation_service.summary(),
            }
        )

    @app.post("/api/validation/reset")
    def validation_reset():
        try:
            payload = _request_json()
        except ValueError as exc:
            return _json_error(str(exc), 400)

        module_id = payload.get("module_id")

        if module_id:
            module_id = str(module_id).strip()

            if catalog_service.get_module(module_id) is None:
                return _json_error(
                    f"Unknown validation module: {module_id}",
                    404,
                )

        reset_count = validation_service.reset_results(
            module_id=module_id or None
        )

        return jsonify(
            {
                "ok": True,
                "reset": reset_count,
                "module_id": module_id or None,
                "summary": validation_service.summary(),
            }
        )

    setattr(app, _ROUTE_MARKER, True)

    LOGGER.info(
        "Validation Matrix API routes registered successfully"
    )


__all__ = ["register_validation_api_routes"]
