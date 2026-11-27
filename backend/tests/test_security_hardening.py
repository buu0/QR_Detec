"""Regression tests for security hardening on top of Production Bundle v3:
1. URL-before-VietQR routing precedence (blocks A000000727 query-string hijack).
2. Fail-closed policy when ML classifier is unavailable (UNVERIFIABLE instead of NO_KNOWN_RISK).
3. Production Bundle v3 startup integrity and exact 0.597483 threshold parity.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.models.schemas import (
    AlertCode,
    PayloadType,
    SecurityVerdict,
    ThreatIntelEvidence,
    URLModelEvidence,
)
from app.services.url_security.model_service import ModelStatus, URLModelService
from app.services.url_security.normalizer import URLNormalizer
from app.services.url_security.policy import URLSecurityPolicy
from app.services.vietqr_parser import classify_payload


class TestRoutingPrecedence:
    @pytest.mark.parametrize(
        "url",
        [
            "https://evil.vn/?x=A000000727",
            "http://phish.example/pay?guid=A000000727&crc=6304ABCD",
            "HTTPS://ATTACKER.COM/A000000727",
        ],
    )
    def test_http_urls_with_napas_guid_route_to_url(self, url: str):
        assert classify_payload(url) == PayloadType.URL

    def test_genuine_vietqr_routes_to_vietqr(self):
        payload = (
            "00020101021238540010A0000007270124000697043601100123456789"
            "0208QRIBFTTA530370454061500005802VN6304653F"
        )
        assert classify_payload(payload) == PayloadType.VIETQR


class TestFailClosedBrokenML:
    @pytest.mark.parametrize(
        "bad_status",
        [
            ModelStatus.INVALID_ARTIFACT,
            ModelStatus.INCOMPATIBLE_FEATURE_SCHEMA,
            ModelStatus.LOADING,
            ModelStatus.INFERENCE_ERROR,
            ModelStatus.NOT_CONFIGURED,
        ],
    )
    def test_unavailable_ml_with_clean_ioc_returns_unverifiable(self, bad_status: ModelStatus):
        norm = URLNormalizer().normalize("https://vietcombank.com.vn/personal")
        model = URLModelEvidence(status=bad_status, model_score=None)
        ti = ThreatIntelEvidence(local_ti_status="NO_MATCH", status="clean", checked=True)
        verdict, _, reasons, alert_code, *_ = URLSecurityPolicy().evaluate(norm, model, ti)
        assert verdict == SecurityVerdict.UNVERIFIABLE
        assert alert_code == AlertCode.URL_UNVERIFIABLE
        assert "MODEL_UNAVAILABLE" in reasons
        assert "EVALUATION_INCONCLUSIVE" in reasons

    def test_fresh_malicious_ioc_still_overrides_broken_ml(self):
        norm = URLNormalizer().normalize("https://aaaalimos.com/personal")
        model = URLModelEvidence(status=ModelStatus.INVALID_ARTIFACT, model_score=None)
        ti = ThreatIntelEvidence(
            local_ti_status="MATCH",
            status="known_malicious",
            checked=True,
            malicious_count=1,
            freshness="fresh",
            sources=["Phishing.Database"],
        )
        verdict, _, reasons, alert_code, *_ = URLSecurityPolicy().evaluate(norm, model, ti)
        assert verdict == SecurityVerdict.MALICIOUS
        assert alert_code == AlertCode.URL_MALICIOUS
        assert "TI_KNOWN_MALICIOUS" in reasons


class TestBundleV3Parity:
    def test_bundle_v3_ready_and_exact_threshold(self):
        bdir = BACKEND_ROOT / "models" / "url_xgb"
        svc = URLModelService(str(bdir / "model.ubj"), str(bdir / "manifest.json"))
        assert svc.status == ModelStatus.READY
        assert abs(svc._ml_threshold - 0.597483) < 1e-6
        assert len(svc._calibrator.x) == 96
        assert svc._iteration_range == (0, 676)

    def test_policy_formats_displayed_probabilities_to_two_decimals(self):
        norm = URLNormalizer().normalize("https://suspicious.example/login")
        ti = ThreatIntelEvidence(local_ti_status="NO_MATCH", status="no_known_risk", sources=["Local IOC"])
        high_model = URLModelEvidence(
            model_status="READY",
            model_score=0.852,
            ml_threshold=0.597483,
            ml_prediction=1,
        )
        verdict, _, _, _, _, _, message, _ = URLSecurityPolicy().evaluate(norm, high_model, ti)
        assert verdict == SecurityVerdict.MALICIOUS
        assert "85.20%" in message
        assert "59.75%" in message

        low_model = URLModelEvidence(
            model_status="READY",
            model_score=0.04321,
            ml_threshold=0.597483,
            ml_prediction=0,
        )
        verdict2, _, _, _, _, _, message2, _ = URLSecurityPolicy().evaluate(norm, low_model, ti)
        assert verdict2 == SecurityVerdict.NO_KNOWN_RISK
        assert "4.32%" in message2
