import pytest

from app.models import validate_model_configuration


def test_model_configuration_is_all_or_none() -> None:
    validate_model_configuration("", "", "")
    validate_model_configuration("https://api.example.com/v1", "model-name", "secret")
    with pytest.raises(ValueError, match="必须同时填写"):
        validate_model_configuration("https://api.example.com/v1", "model-name", "")
    with pytest.raises(ValueError, match="必须同时填写"):
        validate_model_configuration("", "", "secret")
