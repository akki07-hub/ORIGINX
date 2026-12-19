from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=BACKEND_DIR / ".env", extra="ignore")

    mongo_uri: str = "mongodb://127.0.0.1:27017"
    mongo_db: str = "originx"
    storage_dir: Path = BACKEND_DIR / "storage"
    frontend_origin: str = "http://localhost:5173"
    public_base_url: str = "http://localhost:5173"  # browser-facing origin; OAuth redirect URIs are built from it
    cookie_secure: bool = False
    session_hours: int = 12
    allow_registration: bool = True
    max_upload_mb: int = 10

    anthropic_api_key: str = ""
    anthropic_model: str = "claude-haiku-5-5"
    virustotal_api_key: str = ""
    virustotal_max_lookups: int = 4  # free tier allows 4 requests/minute
    abuseipdb_api_key: str = ""
    geoip_city_db: str = ""
    geoip_asn_db: str = ""
    dns_timeout: float = 4.0

    token_encryption_key: str = ""  # Fernet key for OAuth tokens
    google_client_id: str = ""
    google_client_secret: str = ""
    microsoft_client_id: str = ""
    microsoft_client_secret: str = ""
    microsoft_tenant: str = "common"


settings = Settings()
