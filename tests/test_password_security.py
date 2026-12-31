import unittest
from unittest.mock import MagicMock, patch

from backend.security.credential_crypto import decrypt_secret, encrypt_secret
from backend.services.auth_service import AuthService, _password_matches
from backend.services.login_security_service import LoginSecurityService
from shared.security.password import (
    hash_password,
    is_hashed_password,
    validate_password_strength,
    verify_password,
)


class PasswordSecurityTests(unittest.TestCase):
    def setUp(self):
        LoginSecurityService.reset_for_tests()

    def test_bcrypt_hash_uses_rounds_12_and_verifies(self):
        hashed = hash_password("StrongPass123")
        self.assertTrue(is_hashed_password(hashed))
        self.assertTrue(hashed.startswith("$2b$12$"))
        self.assertTrue(verify_password("StrongPass123", hashed))
        self.assertFalse(verify_password("WrongPass123", hashed))

    def test_plaintext_password_fallback_is_rejected(self):
        self.assertFalse(is_hashed_password("PlainText9"))
        self.assertFalse(verify_password("PlainText9", "PlainText9"))
        self.assertFalse(_password_matches("PlainText9", "PlainText9"))

    def test_validate_password_strength(self):
        self.assertEqual(validate_password_strength("short1"), (False, "Password must be at least 10 characters long"))
        self.assertEqual(validate_password_strength("onlyletters"), (False, "Password must contain at least one number"))
        self.assertEqual(validate_password_strength("1234567890"), (False, "Password must contain at least one letter"))
        self.assertEqual(validate_password_strength("StrongPass1"), (True, None))

    def test_decrypt_secret_rejects_plaintext(self):
        encrypted = encrypt_secret("MyRdpSecret123!")
        self.assertTrue(encrypted.startswith("enc:v1:"))
        self.assertEqual(decrypt_secret(encrypted), "MyRdpSecret123!")
        self.assertEqual(decrypt_secret("UnencryptedSecret"), "")
        self.assertEqual(decrypt_secret(""), "")
        self.assertEqual(decrypt_secret(None), "")

    @patch.object(LoginSecurityService, "_redis", return_value=None)
    def test_login_lockout_triggers_and_clears(self, _redis):
        for _ in range(4):
            locked, _ = LoginSecurityService.record_failure("acme", "alice", "10.0.0.1")
            self.assertFalse(locked)
        locked, retry_after = LoginSecurityService.record_failure("acme", "alice", "10.0.0.1")
        self.assertTrue(locked)
        self.assertGreater(retry_after, 0)

        still_locked, _ = LoginSecurityService.is_locked("acme", "alice", "10.0.0.1")
        self.assertTrue(still_locked)
        other_ip_locked, _ = LoginSecurityService.is_locked("acme", "alice", "10.0.0.2")
        self.assertFalse(other_ip_locked)

        LoginSecurityService.clear("acme", "alice", "10.0.0.1")
        self.assertFalse(LoginSecurityService.is_locked("acme", "alice", "10.0.0.1")[0])

    @patch("backend.services.auth_service._log_login_event")
    @patch.object(LoginSecurityService, "_redis", return_value=None)
    @patch("backend.services.auth_service.User.find_by_username")
    @patch("backend.services.auth_service.Tenant.get_by_code")
    def test_auth_login_returns_429_when_locked(self, get_tenant, find_user, _redis, _audit):
        get_tenant.return_value = {"_id": "t1", "is_active": True, "registration_status": "active"}
        mock_user = MagicMock()
        mock_user.get.side_effect = lambda k, d=None: {"password": hash_password("CorrectPass1")}.get(k, d)
        find_user.return_value = mock_user

        statuses = []
        for _ in range(5):
            _, _, status = AuthService.login("alice", "WrongPass99", company="acme", ip_address="1.2.3.4")
            statuses.append(status)
        self.assertEqual(statuses, [401, 401, 401, 401, 429])

        user, msg, status = AuthService.login("alice", "CorrectPass1", company="acme", ip_address="1.2.3.4")
        self.assertIsNone(user)
        self.assertEqual(status, 429)
        self.assertIn("Too many failed login attempts", msg)

    @patch("backend.services.auth_service._revoke_user_sessions")
    @patch("backend.services.auth_service.User.update")
    @patch("backend.services.auth_service.User.get_by_id")
    @patch("backend.services.auth_service.User.to_dict", return_value={"id": "u1"})
    def test_update_user_revokes_sessions_on_password_change(self, _to_dict, get_by_id, update, revoke):
        actor = MagicMock()
        actor.get.side_effect = lambda k, d=None: {"tenant_id": "t1"}.get(k, d)
        target = MagicMock()
        target.id = "u1"
        target.username = "alice"
        target.get.side_effect = lambda k, d=None: {"tenant_id": "t1"}.get(k, d)
        get_by_id.side_effect = [actor, target, target]

        resp, code = AuthService.update_user("u1", {"password": "NewStrongPass1"}, "admin1", "1.2.3.4")
        self.assertEqual(code, 200)
        self.assertTrue(resp["success"])
        saved_updates = update.call_args.args[1]
        self.assertTrue(is_hashed_password(saved_updates["password"]))
        revoke.assert_called_once_with("u1", reason="password_changed")


if __name__ == "__main__":
    unittest.main()
