package externalsource

import (
	"errors"
	"fmt"
	"time"
)

// ErrorCode is a stable classification for external-source admission failures.
type ErrorCode string

const (
	ErrorInvalidURL           ErrorCode = "external_source_invalid_url"
	ErrorInvalidSource        ErrorCode = "external_source_invalid_source"
	ErrorTargetBlocked        ErrorCode = "external_source_target_blocked"
	ErrorDNS                  ErrorCode = "external_source_dns_failed"
	ErrorRedirectDenied       ErrorCode = "external_source_redirect_denied"
	ErrorTooManyRedirects     ErrorCode = "external_source_too_many_redirects"
	ErrorCredentialDenied     ErrorCode = "external_source_credential_denied"
	ErrorTransport            ErrorCode = "external_source_transport_failed"
	ErrorHTTPStatus           ErrorCode = "external_source_http_status"
	ErrorUnsupportedEncoding  ErrorCode = "external_source_unsupported_encoding"
	ErrorArtifactTooLarge     ErrorCode = "external_source_artifact_too_large"
	ErrorArtifactEmpty        ErrorCode = "external_source_artifact_empty"
	ErrorGitHubRelease        ErrorCode = "external_source_github_release_failed"
	ErrorGitHubRateLimited    ErrorCode = "external_source_github_rate_limited"
	ErrorGitHubAssetMissing   ErrorCode = "external_source_github_asset_missing"
	ErrorGitHubAssetAmbiguous ErrorCode = "external_source_github_asset_ambiguous"
	ErrorStageInvalid         ErrorCode = "external_source_stage_invalid"
	ErrorStageIntegrity       ErrorCode = "external_source_stage_integrity_failed"
	ErrorQuotaExceeded        ErrorCode = "external_source_quota_exceeded"
)

// Error intentionally omits the wrapped cause from Error() so URL query
// credentials and transport headers cannot be copied into user-facing errors.
type Error struct {
	Code       ErrorCode
	Operation  string
	DisplayURL string
	StatusCode int
	RetryAfter time.Duration
	cause      error
}

func (e *Error) Error() string {
	if e == nil {
		return "external source error"
	}
	message := string(e.Code)
	if e.Operation != "" {
		message = e.Operation + ": " + message
	}
	if e.DisplayURL != "" {
		message += " (" + e.DisplayURL + ")"
	}
	return message
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

func externalError(code ErrorCode, operation, displayURL string, cause error) error {
	return &Error{Code: code, Operation: operation, DisplayURL: displayURL, cause: cause}
}

func externalHTTPError(operation, displayURL string, statusCode int, retryAfter time.Duration, cause error) error {
	return &Error{
		Code: ErrorHTTPStatus, Operation: operation, DisplayURL: displayURL,
		StatusCode: statusCode, RetryAfter: retryAfter, cause: cause,
	}
}

// NewHTTPStatusError creates a safe response-status error for host-neutral
// transports and deterministic retry tests. It never retains headers or body.
func NewHTTPStatusError(operation, displayURL string, statusCode int, retryAfter time.Duration) error {
	return externalHTTPError(operation, displayURL, statusCode, retryAfter, fmt.Errorf("unexpected HTTP status %d", statusCode))
}

// CodeOf returns the stable external-source code carried by err.
func CodeOf(err error) ErrorCode {
	var external *Error
	if errors.As(err, &external) {
		return external.Code
	}
	return ""
}

// HTTPStatusOf returns only the response status retained for retry and stable
// classification. Response headers and bodies are never retained.
func HTTPStatusOf(err error) int {
	var external *Error
	if errors.As(err, &external) {
		return external.StatusCode
	}
	return 0
}

// RetryAfterOf returns a bounded server retry hint when one was present.
func RetryAfterOf(err error) time.Duration {
	var external *Error
	if errors.As(err, &external) {
		return external.RetryAfter
	}
	return 0
}

func invalidSource(operation string, format string, args ...any) error {
	return externalError(ErrorInvalidSource, operation, "", fmt.Errorf(format, args...))
}
