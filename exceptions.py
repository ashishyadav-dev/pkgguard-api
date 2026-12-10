class ExternalServiceError(Exception):
    """Raised when an upstream external API fails, times out, or returns invalid data."""

    def __init__(self, message: str, status_code: int = 503) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
