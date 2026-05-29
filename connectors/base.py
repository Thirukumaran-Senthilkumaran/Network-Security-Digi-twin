"""Shared types and errors for cloud API connectors."""


class ConnectorError(Exception):
    """API or transport failure talking to an external controller."""


class ConnectorAuthError(ConnectorError):
    """Invalid, expired, or insufficient API credentials."""


class ConnectorHTTPError(ConnectorError):
    def __init__(self, message: str, status_code: int):
        super().__init__(message)
        self.status_code = status_code
