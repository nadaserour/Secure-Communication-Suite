"""Input validation. Raise ValidationError on bad input."""
from config import settings


class ValidationError(ValueError):
    pass


def validate_username(username) -> str:
    if not isinstance(username, str) or not settings.USERNAME_RE.match(username):
        raise ValidationError("username must be 3-32 characters: letters, digits, '_', '.', '-'")
    return username


def validate_password(password, username=None) -> str:
    if not isinstance(password, str):
        raise ValidationError("password must be text")
    if not (settings.MIN_PASSWORD_LEN <= len(password) <= settings.MAX_PASSWORD_LEN):
        raise ValidationError(
            f"password must be {settings.MIN_PASSWORD_LEN}-{settings.MAX_PASSWORD_LEN} characters")
    if not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        raise ValidationError("password must contain at least one letter and one digit")
    if username and password.lower() == username.lower():
        raise ValidationError("password must not equal the username")
    return password


def validate_text(text) -> str:
    if not isinstance(text, str) or not text:
        raise ValidationError("message must be non-empty text")
    if len(text) > settings.MAX_MESSAGE_CHARS:
        raise ValidationError(f"message longer than {settings.MAX_MESSAGE_CHARS} characters")
    return text
