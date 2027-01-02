"""The API description (0.5.6): served at /api/openapi.yaml and valid
OpenAPI 3.1. The Go test TestOpenAPIMatchesRoutes checks it covers every route."""
import pytest
import yaml
from openapi_spec_validator import validate

import lib


@pytest.mark.plan("T135")
def test_openapi_is_served_and_valid():
    r = lib.Client().get("/api/openapi.yaml", raw=True)
    spec = yaml.safe_load(r.text)
    validate(spec)
    assert spec["openapi"].startswith("3.1")
    assert "/api/fs/{type}" in spec["paths"] and "/api/auth/login/mfa" in spec["paths"]
