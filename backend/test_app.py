"""Automated unit and API tests for the FraudLink Detector backend."""

import unittest

from app import create_app


class FraudLinkBackendTests(unittest.TestCase):
    """Verify endpoints, rule-based detection, and error handling."""

    def setUp(self) -> None:
        self.app = create_app()
        self.app.testing = True
        self.client = self.app.test_client()

    def test_health_endpoint(self) -> None:
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["analysis_type"], "rule-based")

    def test_high_risk_phishing_url(self) -> None:
        response = self.client.post(
            "/api/analyze",
            json={"url": "http://paypa1-secure-login-verify.xyz/account/update"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["risk_level"], "High Risk")
        self.assertEqual(data["classification"], "potentially_fraudulent")
        self.assertEqual(data["verdict"], "Potentially Fraudulent")
        self.assertGreaterEqual(data["risk_score"], 60)
        self.assertTrue(len(data["indicators"]) >= 3)
        self.assertEqual(data["analysis_type"], "rule-based")

    def test_suspicious_shortened_url(self) -> None:
        response = self.client.post(
            "/api/analyze-url",
            json={"url": "https://bit.ly/verify-reward"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["risk_level"], "Suspicious")
        self.assertEqual(data["classification"], "suspicious")
        self.assertGreaterEqual(data["risk_score"], 25)
        self.assertLess(data["risk_score"], 60)

    def test_low_risk_url_never_claims_guaranteed_safe(self) -> None:
        response = self.client.post(
            "/api/analyze",
            json={"url": "https://www.wikipedia.org/wiki/Cybersecurity"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["risk_level"], "Low Risk")
        self.assertEqual(data["classification"], "low_risk")
        self.assertLess(data["risk_score"], 25)
        self.assertIn("never guarantees", data["disclaimer"].lower())

    def test_message_with_embedded_url(self) -> None:
        response = self.client.post(
            "/api/analyze",
            json={
                "message": (
                    "URGENT: Your bank account will be suspended! "
                    "Verify your KYC and share OTP at http://192.168.1.25/kyc-login"
                )
            },
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["risk_level"], "High Risk")
        self.assertIn("http://192.168.1.25/kyc-login", data["analyzed_urls"])

    def test_error_handling_empty_payload(self) -> None:
        response = self.client.post("/api/analyze", json={})
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertIn("error", data)

    def test_error_handling_invalid_url_with_spaces(self) -> None:
        response = self.client.post("/api/analyze", json={"url": "not a valid url"})
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertIn("error", data)

    def test_error_handling_non_json_body(self) -> None:
        response = self.client.post("/api/analyze", data="hello")
        self.assertEqual(response.status_code, 400)
        data = response.get_json()
        self.assertIn("error", data)

    def test_error_handling_wrong_method_and_not_found(self) -> None:
        res_405 = self.client.get("/api/analyze")
        self.assertEqual(res_405.status_code, 405)

        res_404 = self.client.get("/api/does-not-exist")
        self.assertEqual(res_404.status_code, 404)

    def test_no_false_positive_on_normal_words_containing_short_brand(self) -> None:
        response = self.client.post(
            "/api/analyze",
            json={"url": "https://startups.com/groups/cybersecurity"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["risk_level"], "Low Risk")
        self.assertEqual(data["risk_score"], 0)
        self.assertEqual(data["indicators"], [])

    def test_message_only_scam_without_url(self) -> None:
        response = self.client.post(
            "/api/analyze",
            json={
                "message": (
                    "FINAL WARNING: Unauthorized login detected! "
                    "Reply and share OTP and CVV immediately!!!"
                )
            },
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn(data["risk_level"], ("Suspicious", "High Risk"))
        self.assertGreaterEqual(data["risk_score"], 40)
        self.assertEqual(data["analyzed_urls"], [])

    def test_at_symbol_and_risky_apk_url(self) -> None:
        response = self.client.post(
            "/api/analyze",
            json={"url": "https://paypal.com@evil-downloads.xyz/bank-app.apk"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["risk_level"], "High Risk")
        titles = " ".join(i["title"].lower() for i in data["indicators"])
        self.assertIn("'@'", titles)
        self.assertIn("downloadable", titles)

    def test_cors_preflight_options_headers(self) -> None:
        response = self.client.options(
            "/api/analyze",
            headers={"Origin": "http://127.0.0.1:5500"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("Access-Control-Allow-Origin"), "*")

    def test_invalid_types_and_oversized_inputs(self) -> None:
        res_type = self.client.post("/api/analyze", json={"url": 12345})
        self.assertEqual(res_type.status_code, 400)

        res_long_url = self.client.post(
            "/api/analyze",
            json={"url": "https://example.com/" + ("a" * 2050)},
        )
        self.assertEqual(res_long_url.status_code, 400)

        res_long_msg = self.client.post(
            "/api/analyze",
            json={"message": "x" * 10005},
        )
        self.assertEqual(res_long_msg.status_code, 400)


if __name__ == "__main__":
    unittest.main()
