class ValidatorError(Exception):
    """A controlled operational error that should be shown without a traceback."""


class DownloadError(ValidatorError):
    """The requested file could not be downloaded safely."""


class InspectionError(ValidatorError):
    """A local inspection engine could not produce a trustworthy result."""
