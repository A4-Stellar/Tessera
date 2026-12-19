package tessera

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
)

// Headers sent with every Tessera webhook delivery.
const (
	HeaderSignature  = "X-Tessera-Signature"
	HeaderEventType  = "X-Tessera-Event-Type"
	HeaderDeliveryID = "X-Tessera-Delivery-ID"
)

const signaturePrefix = "sha256="

var (
	// ErrNoWebhookSecrets is returned when no signing secret was supplied.
	ErrNoWebhookSecrets = errors.New("tessera webhook: no signing secret configured")
	// ErrInvalidSignature is returned when the signature header does not match any secret.
	ErrInvalidSignature = errors.New("tessera webhook: invalid signature")
	// ErrMissingHeader is returned when a required delivery header is absent.
	ErrMissingHeader = errors.New("tessera webhook: missing required header")
	// ErrDuplicateDelivery is returned for a delivery ID that was already processed.
	// Answer the sender with a success status: the delivery is safe to ignore.
	ErrDuplicateDelivery = errors.New("tessera webhook: duplicate delivery")
)

// DeliveryDeduper records delivery IDs so a redelivered event is processed once.
// Implementations must be safe for concurrent use and should persist IDs for at
// least as long as the sender retries.
type DeliveryDeduper interface {
	// RecordIfNew stores deliveryID and returns true, or returns false if it was already stored.
	RecordIfNew(deliveryID string) bool
}

// WebhookDelivery is a verified webhook delivery.
type WebhookDelivery struct {
	DeliveryID string
	EventType  string
	Body       []byte
}

// VerifyWebhookSignature checks the X-Tessera-Signature value against the body.
//
// secrets holds every active signing secret. During a key rotation, pass both the
// old and the new secret until the sender has switched over. Each secret's digest
// is compared with hmac.Equal, which runs in constant time, and every secret is
// checked even after a match, so the timing does not reveal which one matched.
func VerifyWebhookSignature(secrets []string, body []byte, signatureHeader string) error {
	if len(secrets) == 0 {
		return ErrNoWebhookSecrets
	}
	if !strings.HasPrefix(signatureHeader, signaturePrefix) {
		return ErrInvalidSignature
	}
	provided := []byte(signatureHeader)
	matched := false
	for _, secret := range secrets {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		expected := []byte(signaturePrefix + hex.EncodeToString(mac.Sum(nil)))
		if hmac.Equal(expected, provided) {
			matched = true
		}
	}
	if !matched {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyAndParse verifies a delivery and returns its headers and body.
//
// Order matters. The signature is checked first, so an unauthenticated request
// never reaches the deduper and cannot poison the ID store. When deduper is not
// nil, a delivery it has already seen returns ErrDuplicateDelivery. Other errors
// mean the request must be rejected.
//
// The sender does not include a timestamp in the signed payload, so replay
// protection is provided by the deduper, not by a skew window.
func VerifyAndParse(secrets []string, header http.Header, body []byte, deduper DeliveryDeduper) (WebhookDelivery, error) {
	if err := VerifyWebhookSignature(secrets, body, header.Get(HeaderSignature)); err != nil {
		return WebhookDelivery{}, err
	}
	deliveryID := header.Get(HeaderDeliveryID)
	if deliveryID == "" {
		return WebhookDelivery{}, ErrMissingHeader
	}
	if deduper != nil && !deduper.RecordIfNew(deliveryID) {
		return WebhookDelivery{}, ErrDuplicateDelivery
	}
	return WebhookDelivery{
		DeliveryID: deliveryID,
		EventType:  header.Get(HeaderEventType),
		Body:       body,
	}, nil
}
