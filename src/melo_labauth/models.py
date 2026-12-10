"""The labauth_ tables. Host apps create them in their own migrations from `metadata`."""
from sqlalchemy import Column, DateTime, ForeignKey, Integer, MetaData, String, Table

metadata = MetaData()

users = Table(
    "labauth_users",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("email", String(254), nullable=False, unique=True),
    Column("password_hash", String(255), nullable=False),
    Column("email_verified_at", DateTime),
    Column("created_at", DateTime, nullable=False),
)

# Only the SHA-256 of the browser's random token is stored.
sessions = Table(
    "labauth_sessions",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("user_id", ForeignKey("labauth_users.id", ondelete="CASCADE"), nullable=False,
           index=True),
    Column("token_hash", String(64), nullable=False, unique=True),
    Column("created_at", DateTime, nullable=False),
    Column("expires_at", DateTime, nullable=False),
)

# Single-use emailed links (purpose "verify" now; "reset" later). Only hashes are stored.
email_tokens = Table(
    "labauth_email_tokens",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("user_id", ForeignKey("labauth_users.id", ondelete="CASCADE"), nullable=False,
           index=True),
    Column("purpose", String(16), nullable=False),
    Column("token_hash", String(64), nullable=False, unique=True),
    Column("created_at", DateTime, nullable=False),
    Column("expires_at", DateTime, nullable=False),
    Column("used_at", DateTime),
)
