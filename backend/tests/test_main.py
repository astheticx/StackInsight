import os
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import DEFAULT_CORS_ORIGINS, app, parse_cors_origins


class CorsOriginTests(unittest.TestCase):
    def test_unset_origins_preserve_local_development_defaults(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(parse_cors_origins(), list(DEFAULT_CORS_ORIGINS))

    def test_parses_multiple_trimmed_exact_production_origins(self):
        with patch.dict(
            os.environ,
            {"CORS_ORIGINS": " https://stackinsight.example , https://preview.example/ "},
            clear=True,
        ):
            self.assertEqual(
                parse_cors_origins(),
                ["https://stackinsight.example", "https://preview.example"],
            )

    def test_rejects_wildcard_origins(self):
        with self.assertRaisesRegex(ValueError, "wildcard"):
            parse_cors_origins("https://stackinsight.example, *")

    def test_rejects_non_origin_paths(self):
        with self.assertRaisesRegex(ValueError, "exact HTTP"):
            parse_cors_origins("https://stackinsight.example/app")


class HealthEndpointTests(unittest.TestCase):
    def test_health_endpoint_returns_service_status(self):
        response = TestClient(app).get("/api/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"status": "ok", "service": "StackInsight API"},
        )

