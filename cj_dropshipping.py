"""Server-side CJdropshipping API 2.0 client for TRENDLY.

Credentials are read only from environment variables. Access tokens never leave
this module and are never included in API responses or logs.
"""
from __future__ import annotations

import os
import threading
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin

import httpx

CJ_BASE_URL = os.getenv("CJ_API_BASE_URL", "https://developers.cjdropshipping.com/api2.0/v1/").rstrip("/") + "/"


class CJError(RuntimeError):
    def __init__(self, message: str, *, code: int | None = None, request_id: str | None = None):
        super().__init__(message)
        self.code = code
        self.request_id = request_id


class CJNotConfigured(CJError):
    pass


class CJDropshippingClient:
    def __init__(self) -> None:
        self.api_key = os.getenv("CJ_API_KEY", "").strip()
        self.timeout = float(os.getenv("CJ_API_TIMEOUT", "25"))
        self._lock = threading.RLock()
        self._access_token = ""
        self._refresh_token = ""
        self._access_expiry = 0.0
        self._refresh_expiry = 0.0

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    @staticmethod
    def _parse_expiry(value: Any, fallback_seconds: int) -> float:
        if isinstance(value, str) and value:
            try:
                return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
            except ValueError:
                pass
        return datetime.now(timezone.utc).timestamp() + fallback_seconds

    @staticmethod
    def _extract_data(payload: Any) -> Any:
        if not isinstance(payload, dict):
            raise CJError("CJ вернул ответ неожиданного формата")
        code = payload.get("code")
        if code is not None and str(code) not in {"200", "0"}:
            raise CJError(
                str(payload.get("message") or "Ошибка CJ API"),
                code=int(code) if str(code).isdigit() else None,
                request_id=payload.get("requestId"),
            )
        if payload.get("result") is False or payload.get("success") is False:
            raise CJError(str(payload.get("message") or "CJ отклонил запрос"), request_id=payload.get("requestId"))
        return payload.get("data", payload)

    def _post_public(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        url = urljoin(CJ_BASE_URL, path.lstrip("/"))
        try:
            response = httpx.post(url, json=body, timeout=self.timeout, headers={"Content-Type": "application/json"})
            response.raise_for_status()
            data = response.json()
        except httpx.TimeoutException as exc:
            raise CJError("CJ не ответил вовремя. Повтори запрос позже.") from exc
        except httpx.HTTPStatusError as exc:
            raise CJError(f"CJ вернул HTTP {exc.response.status_code}") from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise CJError("Не удалось связаться с CJ API") from exc
        return data

    def _ensure_token(self) -> str:
        if not self.api_key:
            raise CJNotConfigured("CJ API пока не подключён. Добавь CJ_API_KEY в .env на сервере.")
        now = datetime.now(timezone.utc).timestamp()
        with self._lock:
            if self._access_token and self._access_expiry > now + 120:
                return self._access_token
            if self._refresh_token and self._refresh_expiry > now + 300:
                raw = self._post_public("authentication/refreshAccessToken", {"refreshToken": self._refresh_token})
            else:
                raw = self._post_public("authentication/getAccessToken", {"apiKey": self.api_key})
            data = self._extract_data(raw)
            if not isinstance(data, dict) or not data.get("accessToken"):
                raise CJError("CJ не вернул access token", request_id=raw.get("requestId"))
            self._access_token = str(data["accessToken"])
            self._refresh_token = str(data.get("refreshToken") or self._refresh_token)
            self._access_expiry = self._parse_expiry(data.get("accessTokenExpiryDate"), 15 * 86400)
            self._refresh_expiry = self._parse_expiry(data.get("refreshTokenExpiryDate"), 180 * 86400)
            return self._access_token

    def request(self, method: str, path: str, *, params: dict[str, Any] | list[tuple[str, Any]] | None = None,
                json_body: dict[str, Any] | list[Any] | None = None) -> Any:
        token = self._ensure_token()
        url = urljoin(CJ_BASE_URL, path.lstrip("/"))
        headers = {"CJ-Access-Token": token, "Content-Type": "application/json"}
        try:
            response = httpx.request(method.upper(), url, params=params, json=json_body, headers=headers, timeout=self.timeout)
            response.raise_for_status()
            raw = response.json()
        except httpx.TimeoutException as exc:
            raise CJError("Истекло время ожидания ответа CJ") from exc
        except httpx.HTTPStatusError as exc:
            raise CJError(f"CJ вернул HTTP {exc.response.status_code}") from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise CJError("Ошибка соединения с CJ API") from exc
        return self._extract_data(raw)

    def test_connection(self) -> dict[str, Any]:
        self._ensure_token()
        # The global warehouse endpoint is a harmless authenticated read.
        warehouses = self.request("GET", "product/globalWarehouseList")
        return {"connected": True, "warehouse_count": len(warehouses) if isinstance(warehouses, list) else None}

    def search_products(self, *, keyword: str = "", page: int = 1, size: int = 50,
                        country_code: str = "CN", verified_warehouse: int = 1) -> Any:
        params: list[tuple[str, Any]] = [("page", page), ("size", min(max(size, 1), 100)),
                                        ("sort", "desc"), ("orderBy", 0),
                                        ("verifiedWarehouse", verified_warehouse),
                                        ("features", "enable_description"), ("features", "enable_video"),
                                        ("features", "enable_category")]
        if keyword.strip():
            params.append(("keyWord", keyword.strip()[:160]))
        if country_code:
            params.append(("countryCode", country_code.upper()[:2]))
        return self.request("GET", "product/listV2", params=params)

    def product_details(self, product_id: str, country_code: str = "") -> Any:
        params: list[tuple[str, Any]] = [("pid", product_id)]
        if country_code:
            params.append(("countryCode", country_code.upper()))
        return self.request("GET", "product/query", params=params)

    def variants(self, product_id: str, country_code: str = "") -> Any:
        params: list[tuple[str, Any]] = [("pid", product_id)]
        if country_code:
            params.append(("countryCode", country_code.upper()))
        return self.request("GET", "product/variant/query", params=params)

    def stock(self, product_id: str) -> Any:
        return self.request("GET", "product/stock/getInventoryByPid", params={"pid": product_id})

    def shipping_options(self, *, variant_id: str, quantity: int, from_country: str,
                         to_country: str, zip_code: str = "") -> Any:
        body: dict[str, Any] = {
            "startCountryCode": from_country.upper(),
            "endCountryCode": to_country.upper(),
            "products": [{"quantity": quantity, "vid": variant_id}],
        }
        if zip_code:
            body["zip"] = zip_code
        return self.request("POST", "logistic/freightCalculate", json_body=body)

    def create_order(self, payload: dict[str, Any]) -> Any:
        # payType=1 returns CJ's hosted checkout URL; TRENDLY does not silently
        # debit a CJ balance or claim that a supplier order is paid.
        return self.request("POST", "shopping/order/createOrderV3", json_body=payload)

    def order_details(self, order_id: str) -> Any:
        return self.request("GET", "shopping/order/getOrderDetail", params={"orderId": order_id})


cj_client = CJDropshippingClient()
