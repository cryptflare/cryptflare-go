package cryptflare

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// VerifyWebhookOptions tunes the timestamp tolerance + clock source.
type VerifyWebhookOptions struct {
	// ToleranceSeconds is the maximum drift allowed between the
	// timestamp baked into the signature and the verifier's clock.
	// Default 300 (5 minutes), also when left at 0. A negative value
	// disables replay protection (do not).
	ToleranceSeconds int
	// Now overrides the wall clock; tests use this to pin a fixed
	// instant.
	Now func() time.Time
}

// WebhookVerificationError wraps every signature failure mode. The
// `Code` field narrows: `webhook_signature_missing`,
// `webhook_signature_malformed`, `webhook_signature_expired`,
// `webhook_signature_mismatch`, `webhook_body_invalid`.
type WebhookVerificationError struct {
	Code    string
	Message string
}

func (e *WebhookVerificationError) Error() string {
	return "cryptflare: " + e.Code + ": " + e.Message
}

// VerifyWebhook checks a Stripe-style `t=<unix>,v1=<hex>` header against
// the raw body and returns the parsed event payload as
// `map[string]any`, comparing in constant time. CryptFlare deliveries do
// not send that header shape: verify them with VerifyWebhookV2.
//
// Re-stringifying parsed JSON breaks the signature. Read the raw body
// from your server's request before parsing.
func VerifyWebhook(body, header, secret string, opts *VerifyWebhookOptions) (map[string]any, error) {
	if header == "" {
		return nil, &WebhookVerificationError{Code: "webhook_signature_missing", Message: "missing X-Cryptflare-Signature header"}
	}
	timestamp, signatures, parseErr := parseSignatureHeader(header)
	if parseErr != nil {
		return nil, parseErr
	}
	if len(signatures) == 0 {
		return nil, &WebhookVerificationError{Code: "webhook_signature_malformed", Message: "no v1 signatures in header"}
	}

	if err := checkTimestamp(timestamp, opts); err != nil {
		return nil, err
	}
	return verifySigned(body, strconv.FormatInt(timestamp, 10), secret, signatures)
}

// WebhookV2Headers are the two headers a CryptFlare delivery carries.
type WebhookV2Headers struct {
	// Timestamp is the value of `X-CryptFlare-Timestamp` (unix seconds).
	Timestamp string
	// Signature is the value of `X-CryptFlare-Signature-V2` (`v2=<hex>`,
	// comma-separated during a signing-secret rotation).
	Signature string
}

// maxTimestampDigits bounds the timestamp header, as the TypeScript and
// Python helpers do.
const maxTimestampDigits = 12

// VerifyWebhookV2 verifies a CryptFlare event-subscription delivery and
// returns the parsed event. The signature is HMAC-SHA256 over
// `<timestamp>.<raw body>`; during a signing-secret rotation the header
// holds one `v2=` entry per secret and any match passes. A timestamp
// outside the tolerance (default 300 seconds) is refused, so a captured
// delivery cannot be replayed.
//
// Read the raw body from your server's request before parsing it.
func VerifyWebhookV2(body string, headers WebhookV2Headers, secret string, opts *VerifyWebhookOptions) (map[string]any, error) {
	if headers.Timestamp == "" || headers.Signature == "" {
		return nil, &WebhookVerificationError{Code: "webhook_signature_missing", Message: "missing X-CryptFlare-Timestamp or X-CryptFlare-Signature-V2 header"}
	}
	timestampText := strings.TrimSpace(headers.Timestamp)
	timestamp, err := strconv.ParseUint(timestampText, 10, 63)
	signatures := parseV2Signatures(headers.Signature)
	if err != nil || len(timestampText) > maxTimestampDigits || len(signatures) == 0 {
		return nil, &WebhookVerificationError{Code: "webhook_signature_malformed", Message: "malformed X-CryptFlare-Timestamp or X-CryptFlare-Signature-V2 header"}
	}
	if err := checkTimestamp(int64(timestamp), opts); err != nil {
		return nil, err
	}
	return verifySigned(body, timestampText, secret, signatures)
}

func parseV2Signatures(header string) []string {
	var out []string
	for _, segment := range strings.Split(header, ",") {
		key, value, _ := strings.Cut(segment, "=")
		value = strings.TrimSpace(value)
		if strings.TrimSpace(key) == "v2" && value != "" {
			out = append(out, strings.ToLower(value))
		}
	}
	return out
}

// checkTimestamp refuses a timestamp outside the tolerance window.
func checkTimestamp(timestamp int64, opts *VerifyWebhookOptions) error {
	tolerance := 300
	now := time.Now
	if opts != nil {
		if opts.ToleranceSeconds != 0 {
			tolerance = opts.ToleranceSeconds
		}
		if opts.Now != nil {
			now = opts.Now
		}
	}
	if tolerance <= 0 {
		return nil
	}
	drift := now().Unix() - timestamp
	if drift < 0 {
		drift = -drift
	}
	if drift > int64(tolerance) {
		return &WebhookVerificationError{
			Code:    "webhook_signature_expired",
			Message: "timestamp outside tolerance window",
		}
	}
	return nil
}

// verifySigned compares the HMAC of `<timestamp>.<body>` with each
// signature in constant time, then parses the body.
func verifySigned(body, timestamp, secret string, signatures []string) (map[string]any, error) {
	expected := hmacSha256Hex(secret, timestamp+"."+body)
	matched := false
	for _, sig := range signatures {
		if hmac.Equal([]byte(sig), []byte(expected)) {
			matched = true
			break
		}
	}
	if !matched {
		return nil, &WebhookVerificationError{Code: "webhook_signature_mismatch", Message: "signature does not match payload"}
	}

	out := map[string]any{}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		return nil, &WebhookVerificationError{Code: "webhook_body_invalid", Message: "body is not valid JSON"}
	}
	return out, nil
}

func parseSignatureHeader(header string) (int64, []string, error) {
	var timestamp int64
	var signatures []string
	for _, segment := range strings.Split(header, ",") {
		idx := strings.IndexByte(segment, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(segment[:idx])
		value := strings.TrimSpace(segment[idx+1:])
		switch key {
		case "t":
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return 0, nil, &WebhookVerificationError{Code: "webhook_signature_malformed", Message: "non-integer timestamp"}
			}
			timestamp = n
		case "v1":
			signatures = append(signatures, value)
		}
	}
	if timestamp == 0 {
		return 0, nil, &WebhookVerificationError{Code: "webhook_signature_malformed", Message: "missing t= timestamp"}
	}
	return timestamp, signatures, nil
}

func hmacSha256Hex(secret, payload string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// IsWebhookVerificationError reports whether err (or any wrapped
// cause) is a `*WebhookVerificationError`.
func IsWebhookVerificationError(err error) bool {
	var w *WebhookVerificationError
	return errors.As(err, &w)
}
