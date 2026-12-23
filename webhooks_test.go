package cryptflare

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"testing"
	"time"
)

const webhookSecret = "whsec_super_secret_value"

func makeWebhookHeader(t *testing.T, body string, ts int64) string {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(webhookSecret))
	mac.Write([]byte(strconv.FormatInt(ts, 10) + "." + body))
	return "t=" + strconv.FormatInt(ts, 10) + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

func TestVerifyWebhookHappyPath(t *testing.T) {
	body := `{"id":"evt_1","type":"secret.rotated"}`
	ts := int64(1_700_000_000)
	header := makeWebhookHeader(t, body, ts)

	event, err := VerifyWebhook(body, header, webhookSecret, &VerifyWebhookOptions{
		Now: func() time.Time { return time.Unix(ts, 0) },
	})
	if err != nil {
		t.Fatalf("VerifyWebhook: %v", err)
	}
	if event["type"] != "secret.rotated" {
		t.Fatalf("got %v", event["type"])
	}
}

func TestVerifyWebhookMissingHeader(t *testing.T) {
	_, err := VerifyWebhook(`{}`, "", webhookSecret, nil)
	if !IsWebhookVerificationError(err) {
		t.Fatalf("expected verification error, got %v", err)
	}
}

func TestVerifyWebhookExpired(t *testing.T) {
	body := `{"id":"evt_1"}`
	ts := int64(1_700_000_000)
	header := makeWebhookHeader(t, body, ts)
	_, err := VerifyWebhook(body, header, webhookSecret, &VerifyWebhookOptions{
		Now: func() time.Time { return time.Unix(ts+600, 0) },
	})
	if !IsWebhookVerificationError(err) {
		t.Fatalf("expected verification error, got %v", err)
	}
}

func TestVerifyWebhookTampered(t *testing.T) {
	body := `{"id":"evt_1"}`
	ts := int64(1_700_000_000)
	header := makeWebhookHeader(t, body, ts)
	_, err := VerifyWebhook(body+"x", header, webhookSecret, &VerifyWebhookOptions{
		Now: func() time.Time { return time.Unix(ts, 0) },
	})
	if !IsWebhookVerificationError(err) {
		t.Fatalf("expected verification error, got %v", err)
	}
}

// What CryptFlare sends: X-CryptFlare-Timestamp + X-CryptFlare-Signature-V2.

const (
	v2Timestamp = int64(1_700_000_000)
	v2Body      = `{"id":"evt_1","type":"secret.rotated"}`
)

func signV2(secret, body string) string {
	return "v2=" + hmacSha256Hex(secret, strconv.FormatInt(v2Timestamp, 10)+"."+body)
}

func v2ClockAt(unix int64) *VerifyWebhookOptions {
	return &VerifyWebhookOptions{Now: func() time.Time { return time.Unix(unix, 0) }}
}

func TestVerifyWebhookV2Accepts(t *testing.T) {
	ts := strconv.FormatInt(v2Timestamp, 10)
	cases := map[string]struct{ body, signature string }{
		"one signature":        {v2Body, signV2(webhookSecret, v2Body)},
		"during a rotation":    {v2Body, signV2("whsec_new", v2Body) + "," + signV2(webhookSecret, v2Body)},
		"a fixed known answer": {"{}", "v2=264b54430b77bf6b87aedc0ac61b3664a725e1e523bab8b9218091bd03dc2455"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			headers := WebhookV2Headers{Timestamp: ts, Signature: tc.signature}
			if _, err := VerifyWebhookV2(tc.body, headers, webhookSecret, v2ClockAt(v2Timestamp)); err != nil {
				t.Fatalf("VerifyWebhookV2: %v", err)
			}
		})
	}
}

func TestVerifyWebhookV2Refuses(t *testing.T) {
	ts := strconv.FormatInt(v2Timestamp, 10)
	good := signV2(webhookSecret, v2Body)
	cases := map[string]struct {
		body, timestamp, signature string
		now                        int64
		code                       string
	}{
		"no timestamp":          {v2Body, "", good, v2Timestamp, "webhook_signature_missing"},
		"no signature":          {v2Body, ts, "", v2Timestamp, "webhook_signature_missing"},
		"timestamp not digits":  {v2Body, "soon", good, v2Timestamp, "webhook_signature_malformed"},
		"legacy header instead": {v2Body, ts, "sha256=abc", v2Timestamp, "webhook_signature_malformed"},
		"too old":               {v2Body, ts, good, v2Timestamp + 301, "webhook_signature_expired"},
		"too new":               {v2Body, ts, good, v2Timestamp - 301, "webhook_signature_expired"},
		"timestamp changed":     {v2Body, strconv.FormatInt(v2Timestamp+1, 10), good, v2Timestamp, "webhook_signature_mismatch"},
		"body changed":          {v2Body + "x", ts, good, v2Timestamp, "webhook_signature_mismatch"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			headers := WebhookV2Headers{Timestamp: tc.timestamp, Signature: tc.signature}
			_, err := VerifyWebhookV2(tc.body, headers, webhookSecret, v2ClockAt(tc.now))
			var verification *WebhookVerificationError
			if !errors.As(err, &verification) || verification.Code != tc.code {
				t.Fatalf("got %v, want %s", err, tc.code)
			}
		})
	}
}
