"""Local OAuth callback security tests; synthetic configuration only."""
import os
import base64
import hashlib
import sys
import unittest
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, urlparse

import google_oauth
import microsoft_oauth
import oauth_state


class OAuthStateTests(unittest.TestCase):
    def test_state_round_trip_is_provider_bound(self):
        state = oauth_state.pack("google", code_verifier="v" * 43, nonce="n")
        self.assertEqual(oauth_state.unpack(state, "google"), {"code_verifier": "v" * 43, "nonce": "n"})
        self.assertIsNone(oauth_state.unpack(state, "microsoft"))

    def test_tampered_state_is_rejected(self):
        state = oauth_state.pack("microsoft", code_verifier="v" * 43)
        replacement = ("A" if state[0] != "A" else "B") + state[1:]
        self.assertIsNone(oauth_state.unpack(replacement, "microsoft"))

    def test_google_callback_state_must_be_signed_and_preserves_pkce_data(self):
        state = google_oauth._pack_state("v" * 43, "analyst@example.test", "rawnonce")
        self.assertEqual(google_oauth._unpack_state(state), ("v" * 43, "analyst@example.test"))
        self.assertEqual(google_oauth._unpack_nonce(state), "rawnonce")
        self.assertIsNone(google_oauth._unpack_state(state[:-1] + ("A" if state[-1] != "A" else "B")))

    def test_microsoft_authorize_uses_exact_uri_state_and_pkce(self):
        config = '{"client_id":"synthetic-id","client_secret":"synthetic-secret","tenant":"common"}'
        with mock.patch.dict(os.environ, {"SIH26106_MS_CLIENT_CONFIG": config,
                                          "SIH26106_MS_REDIRECT_URI": "http://localhost:8501/"}):
            url, state = microsoft_oauth.get_authorization_url("analyst@example.test")
        query = parse_qs(urlparse(url).query)
        self.assertEqual(query["redirect_uri"], ["http://localhost:8501/"])
        self.assertEqual(query["state"], [state])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        transaction = oauth_state.unpack(state[len(microsoft_oauth.STATE_PREFIX):], "microsoft")
        verifier = transaction["code_verifier"]
        self.assertGreaterEqual(len(verifier), 43)
        expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        self.assertEqual(query["code_challenge"], [expected])

    def test_google_redirect_uri_is_not_normalized(self):
        with mock.patch.dict(os.environ, {"SIH26106_GOOGLE_REDIRECT_URI": "http://localhost:8501/"}):
            self.assertEqual(google_oauth.redirect_uri(), "http://localhost:8501/")

    def test_microsoft_rejects_missing_or_tampered_state_before_network(self):
        with mock.patch.object(microsoft_oauth, "_load_client_secret", return_value={"client_id": "synthetic"}), \
             mock.patch.object(microsoft_oauth, "_post_form") as post:
            with self.assertRaises(ValueError):
                microsoft_oauth.exchange_code_for_token("synthetic-code", None)
            state = microsoft_oauth.STATE_PREFIX + oauth_state.pack("microsoft", code_verifier="v" * 43)
            tampered = state[:-1] + ("A" if state[-1] != "A" else "B")
            with self.assertRaises(ValueError):
                microsoft_oauth.exchange_code_for_token("synthetic-code", tampered)
            post.assert_not_called()

    def test_microsoft_exchange_keeps_tokens_in_session_and_sends_verifier(self):
        config = '{"client_id":"synthetic-id","client_secret":"synthetic-secret","tenant":"common"}'
        with mock.patch.dict(os.environ, {"SIH26106_MS_CLIENT_CONFIG": config}), \
             mock.patch.dict(sys.modules, {"streamlit": SimpleNamespace(session_state={})}) as modules:
            session = modules["streamlit"].session_state
            auth_url, state = microsoft_oauth.get_authorization_url()
            transaction = oauth_state.unpack(state[len(microsoft_oauth.STATE_PREFIX):], "microsoft")
            with mock.patch.object(microsoft_oauth, "_post_form", return_value={
                    "access_token": "synthetic-access", "refresh_token": "synthetic-refresh", "expires_in": 3600
            }) as post, mock.patch.object(microsoft_oauth, "fetch_email", return_value="person@example.test"):
                token, email = microsoft_oauth.exchange_code_for_token("synthetic-code", state)
            self.assertEqual((token, email), ("synthetic-access", "person@example.test"))
            self.assertEqual(post.call_args.args[1]["code_verifier"], transaction["code_verifier"])
            self.assertEqual(session[microsoft_oauth._SESSION_TOKEN_KEY]["refresh_token"], "synthetic-refresh")
            self.assertEqual(microsoft_oauth.get_cached_access_token(), "synthetic-access")
            microsoft_oauth.clear_saved_token()
            self.assertNotIn(microsoft_oauth._SESSION_TOKEN_KEY, session)


if __name__ == "__main__":
    unittest.main()
