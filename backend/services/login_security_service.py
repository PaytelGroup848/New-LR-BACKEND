import hashlib
import math
from threading import Lock
from time import monotonic

from backend.core.config import settings
from backend.services.agent_presence_service import AgentPresenceService


class LoginSecurityService:
    PREFIX = "lr:login-security"
    _lock = Lock()
    _memory = {}

    @classmethod
    def max_attempts(cls):
        return max(int(getattr(settings, "LOGIN_MAX_FAILED_ATTEMPTS", 5)), 1)

    @classmethod
    def lockout_seconds(cls):
        return max(int(getattr(settings, "LOGIN_LOCKOUT_SECONDS", 900)), 60)

    @classmethod
    def _account_max_attempts(cls):
        return cls.max_attempts() * 3

    @classmethod
    def _hash_part(cls, value):
        normalized = str(value or "").strip().lower()
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:24]

    @classmethod
    def _keys(cls, company, username, ip_address):
        comp_hash = cls._hash_part(company or "_default")
        user_hash = cls._hash_part(username)
        ip_hash = cls._hash_part(ip_address or "unknown")
        return (
            f"{cls.PREFIX}:ip:{comp_hash}:{user_hash}:{ip_hash}",
            f"{cls.PREFIX}:acct:{comp_hash}:{user_hash}",
        )

    @classmethod
    def _redis(cls):
        try:
            return AgentPresenceService.redis_client()
        except Exception:
            return None

    @classmethod
    def _mem_get(cls, key):
        now = monotonic()
        with cls._lock:
            entry = cls._memory.get(key)
            if not entry:
                return 0, 0
            count, expires_at = entry
            if now >= expires_at:
                cls._memory.pop(key, None)
                return 0, 0
            return count, max(1, int(math.ceil(expires_at - now)))

    @classmethod
    def _mem_incr(cls, key, ttl):
        now = monotonic()
        with cls._lock:
            entry = cls._memory.get(key)
            if not entry or now >= entry[1]:
                cls._memory[key] = (1, now + ttl)
                return 1, ttl
            count = entry[0] + 1
            expires_at = now + ttl
            cls._memory[key] = (count, expires_at)
            return count, max(1, int(math.ceil(expires_at - now)))

    @classmethod
    def _mem_delete(cls, *keys):
        with cls._lock:
            for key in keys:
                cls._memory.pop(key, None)

    @classmethod
    def is_locked(cls, company, username, ip_address=None):
        ip_key, acct_key = cls._keys(company, username, ip_address)
        ip_limit = cls.max_attempts()
        acct_limit = cls._account_max_attempts()
        client = cls._redis()
        if client:
            try:
                pipe = client.pipeline()
                pipe.get(ip_key)
                pipe.ttl(ip_key)
                pipe.get(acct_key)
                pipe.ttl(acct_key)
                ip_count, ip_ttl, acct_count, acct_ttl = pipe.execute()
                if int(ip_count or 0) >= ip_limit:
                    return True, max(int(ip_ttl or 0), 1)
                if int(acct_count or 0) >= acct_limit:
                    return True, max(int(acct_ttl or 0), 1)
                return False, 0
            except Exception:
                pass
        ip_count, ip_ttl = cls._mem_get(ip_key)
        if ip_count >= ip_limit:
            return True, ip_ttl
        acct_count, acct_ttl = cls._mem_get(acct_key)
        if acct_count >= acct_limit:
            return True, acct_ttl
        return False, 0

    @classmethod
    def record_failure(cls, company, username, ip_address=None):
        ip_key, acct_key = cls._keys(company, username, ip_address)
        ttl = cls.lockout_seconds()
        ip_limit = cls.max_attempts()
        acct_limit = cls._account_max_attempts()
        client = cls._redis()
        if client:
            try:
                pipe = client.pipeline()
                pipe.incr(ip_key)
                pipe.expire(ip_key, ttl)
                pipe.incr(acct_key)
                pipe.expire(acct_key, ttl)
                ip_count, _, acct_count, _ = pipe.execute()
                locked = int(ip_count) >= ip_limit or int(acct_count) >= acct_limit
                return locked, ttl if locked else 0
            except Exception:
                pass
        ip_count, ip_ttl = cls._mem_incr(ip_key, ttl)
        acct_count, acct_ttl = cls._mem_incr(acct_key, ttl)
        if ip_count >= ip_limit:
            return True, ip_ttl
        if acct_count >= acct_limit:
            return True, acct_ttl
        return False, 0

    @classmethod
    def clear(cls, company, username, ip_address=None):
        ip_key, acct_key = cls._keys(company, username, ip_address)
        client = cls._redis()
        if client:
            try:
                client.delete(ip_key, acct_key)
                return
            except Exception:
                pass
        cls._mem_delete(ip_key, acct_key)

    @classmethod
    def reset_for_tests(cls):
        with cls._lock:
            cls._memory.clear()
