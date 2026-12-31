from passlib.context import CryptContext

BCRYPT_PREFIXES = ("$2a$", "$2b$", "$2y$")

pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
    bcrypt__rounds=12,
)


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def is_hashed_password(value) -> bool:
    if not isinstance(value, str):
        return False
    return value.startswith(BCRYPT_PREFIXES)


def verify_password(
    plain_password: str,
    hashed_password: str
) -> bool:
    if not plain_password or not is_hashed_password(hashed_password):
        return False
    try:
        return pwd_context.verify(
            plain_password,
            hashed_password
        )
    except Exception:
        return False


def validate_password_strength(password: str, min_length: int = 10):
    text = str(password or "")
    if len(text) < min_length:
        return False, f"Password must be at least {min_length} characters long"
    if len(text.encode("utf-8")) > 72:
        return False, "Password must be at most 72 bytes long"
    if not any(ch.isalpha() for ch in text):
        return False, "Password must contain at least one letter"
    if not any(ch.isdigit() for ch in text):
        return False, "Password must contain at least one number"
    return True, None