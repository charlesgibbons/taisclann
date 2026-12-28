package adapters

import (
	"net/http"
	"net/url"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/awssig"
)

// AWS Signature Version 4 lives in internal/awssig, shared with the KMS key
// provider.

type awsCreds = awssig.Creds

func awsURIEncode(s string, path bool) string { return awssig.URIEncode(s, path) }
func awsCanonicalQuery(q url.Values) string   { return awssig.CanonicalQuery(q) }
func awsSigningKey(secret, date, region, service string) []byte {
	return awssig.SigningKey(secret, date, region, service)
}
func awsSign(req *http.Request, body []byte, c awsCreds, region, service string, now time.Time) {
	awssig.Sign(req, body, c, region, service, now)
}
